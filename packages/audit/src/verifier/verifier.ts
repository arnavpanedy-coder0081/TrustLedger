import {
  type AuditStore,
  type VerificationResult,
  type VerificationBrokenLink,
  computeEventHash,
  GENESIS_HASH,
  defaultMetrics
} from '@role-audit/core';

export class AuditChainVerifier {
  private store: AuditStore;

  constructor(store: AuditStore) {
    this.store = store;
  }

  /**
   * Verifies the tamper-evident hash chain for a specific tenant or all streams.
   * Recalculates hashes and detects modification, deletion (including tail truncation),
   * insertion, reordering, and checkpoint/head mismatches.
   */
  public async verifyTenantChain(
    tenantId: string,
    options?: { limit?: number; offset?: number }
  ): Promise<VerificationResult> {
    const startTime = performance.now();
    const checkedAt = new Date().toISOString();
    const isFullChain = !options?.limit && !options?.offset && tenantId !== '*';

    const events = await this.store.getEvents(tenantId, {
      ascending: true,
      limit: options?.limit,
      offset: options?.offset
    });

    const chainHead = isFullChain ? await this.store.getChainHead(tenantId) : null;
    const latestCheckpoint =
      isFullChain && this.store.getLatestCheckpoint
        ? await this.store.getLatestCheckpoint(tenantId)
        : null;

    const warnings: string[] = [];
    if (isFullChain && !latestCheckpoint && events.length > 0) {
      warnings.push(
        'No external/signed checkpoint found; hash chaining provides tamper evidence against partial edits, not physical immutability against privileged full-chain rewrites.'
      );
    }

    let firstBrokenLink: VerificationBrokenLink | undefined;
    let verifiedAgainstHead = false;
    let verifiedAgainstCheckpoint = false;

    if (events.length === 0) {
      if (chainHead && chainHead.event_count > 0) {
        firstBrokenLink = {
          index: 0,
          audit_id: chainHead.last_audit_id,
          expected_previous_hash: GENESIS_HASH,
          actual_previous_hash: GENESIS_HASH,
          expected_event_hash: chainHead.last_hash,
          actual_event_hash: 'MISSING',
          reason: 'COUNT_MISMATCH',
          details: `Chain head expects ${chainHead.event_count} events (last_hash=${chainHead.last_hash}), but 0 events were found in storage (possible stream deletion).`
        };
      } else if (latestCheckpoint && latestCheckpoint.event_count > 0) {
        firstBrokenLink = {
          index: 0,
          audit_id: latestCheckpoint.last_audit_id,
          expected_previous_hash: GENESIS_HASH,
          actual_previous_hash: GENESIS_HASH,
          expected_event_hash: latestCheckpoint.last_hash,
          actual_event_hash: 'MISSING',
          reason: 'CHECKPOINT_MISMATCH',
          details: `Checkpoint "${latestCheckpoint.checkpoint_id}" expects at least ${latestCheckpoint.event_count} events, but 0 events were found.`
        };
      }

      const durationMs = performance.now() - startTime;
      const verified = !firstBrokenLink;
      const result: VerificationResult = {
        tenant_id: tenantId,
        verified,
        total_events: 0,
        genesis_hash: GENESIS_HASH,
        head_hash: null,
        expected_head_hash: chainHead?.last_hash ?? null,
        expected_event_count: chainHead?.event_count ?? 0,
        verified_against_head: Boolean(chainHead && verified),
        verified_against_checkpoint: Boolean(latestCheckpoint && verified),
        warnings: warnings.length > 0 ? warnings : undefined,
        first_broken_link: firstBrokenLink,
        duration_ms: durationMs,
        checked_at: checkedAt
      };
      defaultMetrics.recordTiming('audit.verification_duration_ms', durationMs);
      defaultMetrics.incrementCounter(
        verified ? 'audit.verification_passed_total' : 'audit.verification_failed_total'
      );
      if (this.store.recordVerificationRun) {
        await this.store.recordVerificationRun(result);
      }
      return result;
    }

    for (let i = 0; i < events.length; i++) {
      const event = events[i]!;

      // 1. Check Genesis Block (only when starting at index 0 of the stream)
      if (i === 0 && !options?.offset) {
        if (event.previous_hash !== GENESIS_HASH) {
          firstBrokenLink = {
            index: 0,
            audit_id: event.audit_id,
            expected_previous_hash: GENESIS_HASH,
            actual_previous_hash: event.previous_hash,
            expected_event_hash: event.event_hash,
            actual_event_hash: event.event_hash,
            reason: 'GENESIS_MISMATCH',
            details: `Root audit event previous_hash does not match the GENESIS_HASH (${GENESIS_HASH})`
          };
          break;
        }
      } else if (i > 0) {
        const prevEvent = events[i - 1]!;

        // 2. Check Chain Predecessor Linkage
        if (event.previous_hash !== prevEvent.event_hash) {
          const isOutOfOrder = event.timestamp < prevEvent.timestamp;
          firstBrokenLink = {
            index: i,
            audit_id: event.audit_id,
            expected_previous_hash: prevEvent.event_hash,
            actual_previous_hash: event.previous_hash,
            expected_event_hash: event.event_hash,
            actual_event_hash: event.event_hash,
            reason: isOutOfOrder ? 'OUT_OF_ORDER' : 'PREVIOUS_HASH_MISMATCH',
            details: isOutOfOrder
              ? `Event out of chronological order at index ${i} (${event.timestamp} preceded by ${prevEvent.timestamp})`
              : `Broken link at index ${i}: event previous_hash does not point to predecessor's event_hash (detected deletion or insertion)`
          };
          break;
        }
      }

      // 3. Recalculate and Verify Canonical SHA-256 Event Hash
      const expectedEventHash = computeEventHash(
        event as unknown as Record<string, unknown>,
        event.previous_hash
      );

      if (expectedEventHash !== event.event_hash) {
        firstBrokenLink = {
          index: i,
          audit_id: event.audit_id,
          expected_previous_hash: event.previous_hash,
          actual_previous_hash: event.previous_hash,
          expected_event_hash: expectedEventHash,
          actual_event_hash: event.event_hash,
          reason: 'EVENT_HASH_MISMATCH',
          details: `Payload or metadata modification detected for audit_id "${event.audit_id}" at index ${i}. Computed hash differs from stored event_hash.`
        };
        break;
      }
    }

    const lastEvent = events[events.length - 1]!;

    // 4. Cross-check against Chain Head to detect tail deletion / truncation
    if (!firstBrokenLink && isFullChain && chainHead) {
      if (events.length !== chainHead.event_count) {
        firstBrokenLink = {
          index: events.length,
          audit_id: chainHead.last_audit_id,
          expected_previous_hash: lastEvent.event_hash,
          actual_previous_hash: lastEvent.event_hash,
          expected_event_hash: chainHead.last_hash,
          actual_event_hash: lastEvent.event_hash,
          reason: 'COUNT_MISMATCH',
          details: `Tail deletion or count mismatch detected: chain head records ${chainHead.event_count} events, but ${events.length} events exist in storage.`
        };
      } else if (lastEvent.event_hash !== chainHead.last_hash) {
        firstBrokenLink = {
          index: events.length - 1,
          audit_id: lastEvent.audit_id,
          expected_previous_hash: lastEvent.previous_hash,
          actual_previous_hash: lastEvent.previous_hash,
          expected_event_hash: chainHead.last_hash,
          actual_event_hash: lastEvent.event_hash,
          reason: 'HEAD_HASH_MISMATCH',
          details: `Tail event hash "${lastEvent.event_hash}" does not match recorded chain head "${chainHead.last_hash}".`
        };
      } else {
        verifiedAgainstHead = true;
      }
    }

    // 5. Cross-check against latest Checkpoint anchor if available
    if (!firstBrokenLink && isFullChain && latestCheckpoint && latestCheckpoint.event_count > 0) {
      if (events.length < latestCheckpoint.event_count) {
        firstBrokenLink = {
          index: events.length,
          audit_id: latestCheckpoint.last_audit_id,
          expected_previous_hash: lastEvent.event_hash,
          actual_previous_hash: lastEvent.event_hash,
          expected_event_hash: latestCheckpoint.last_hash,
          actual_event_hash: lastEvent.event_hash,
          reason: 'CHECKPOINT_MISMATCH',
          details: `Stored event count (${events.length}) is less than anchored checkpoint count (${latestCheckpoint.event_count}).`
        };
      } else {
        const anchoredEvent = events[latestCheckpoint.event_count - 1];
        if (
          !anchoredEvent ||
          anchoredEvent.event_hash !== latestCheckpoint.last_hash ||
          anchoredEvent.audit_id !== latestCheckpoint.last_audit_id
        ) {
          firstBrokenLink = {
            index: latestCheckpoint.event_count - 1,
            audit_id: anchoredEvent?.audit_id || latestCheckpoint.last_audit_id,
            expected_previous_hash: anchoredEvent?.previous_hash || GENESIS_HASH,
            actual_previous_hash: anchoredEvent?.previous_hash || GENESIS_HASH,
            expected_event_hash: latestCheckpoint.last_hash,
            actual_event_hash: anchoredEvent?.event_hash || 'MISSING',
            reason: 'CHECKPOINT_MISMATCH',
            details: `Audit stream diverges from signed checkpoint "${latestCheckpoint.checkpoint_id}" at event #${latestCheckpoint.event_count}.`
          };
        } else {
          verifiedAgainstCheckpoint = true;
        }
      }
    }

    const durationMs = performance.now() - startTime;
    const verified = !firstBrokenLink;

    const result: VerificationResult = {
      tenant_id: tenantId,
      verified,
      total_events: events.length,
      genesis_hash: GENESIS_HASH,
      head_hash: lastEvent.event_hash,
      expected_head_hash: chainHead?.last_hash ?? lastEvent.event_hash,
      expected_event_count: chainHead?.event_count ?? events.length,
      verified_against_head: verifiedAgainstHead,
      verified_against_checkpoint: verifiedAgainstCheckpoint,
      warnings: warnings.length > 0 ? warnings : undefined,
      first_broken_link: firstBrokenLink,
      duration_ms: durationMs,
      checked_at: checkedAt
    };

    defaultMetrics.recordTiming('audit.verification_duration_ms', durationMs);
    defaultMetrics.incrementCounter(
      verified ? 'audit.verification_passed_total' : 'audit.verification_failed_total'
    );

    if (this.store.recordVerificationRun) {
      await this.store.recordVerificationRun(result);
    }

    return result;
  }
}
