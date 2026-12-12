import {
  type AuditCheckpoint,
  type AuditStore,
  generateUuid,
  hmacSha256,
  sha256,
  timingSafeEqualString,
  validateConfiguredSecret,
  defaultLogger
} from '@role-audit/core';

export class CheckpointManager {
  private store: AuditStore;
  private signingSecret?: string;

  constructor(store: AuditStore, signingSecret?: string) {
    this.store = store;
    const configured = signingSecret ?? process.env.CHECKPOINT_SIGNING_SECRET;
    this.signingSecret = validateConfiguredSecret(configured, 'CHECKPOINT_SIGNING_SECRET', {
      requiredInProduction: true,
      minLength: 16
    });
    if (!this.signingSecret) {
      defaultLogger.warn(
        'CheckpointManager initialized without HMAC signingSecret; checkpoints use unkeyed SHA-256 digests and are suitable for local dev only'
      );
    }
  }

  /**
   * Generates a tamper-evident checkpoint anchor for a tenant's audit chain.
   */
  public async createCheckpoint(tenantId: string): Promise<AuditCheckpoint | null> {
    const head = await this.store.getChainHead(tenantId);
    if (!head) {
      return null;
    }

    const checkpointId = generateUuid();
    const createdAt = new Date().toISOString();

    const signaturePayload = `${checkpointId}|${tenantId}|${head.event_count}|${head.last_audit_id}|${head.last_hash}|${createdAt}`;
    const signature = this.signingSecret
      ? hmacSha256(this.signingSecret, signaturePayload)
      : sha256(signaturePayload);

    const checkpoint: AuditCheckpoint = {
      checkpoint_id: checkpointId,
      tenant_id: tenantId,
      event_count: head.event_count,
      last_audit_id: head.last_audit_id,
      last_hash: head.last_hash,
      created_at: createdAt,
      signature,
      signature_algorithm: this.signingSecret ? 'HMAC-SHA256' : 'SHA256-UNKEYED'
    };

    if (this.store.saveCheckpoint) {
      await this.store.saveCheckpoint(checkpoint);
    }

    return checkpoint;
  }

  /**
   * Validates if a checkpoint signature is mathematically authentic using constant-time comparison.
   */
  public verifyCheckpointSignature(checkpoint: AuditCheckpoint): boolean {
    if (!checkpoint.signature) {
      return false;
    }
    if (checkpoint.signature_algorithm === 'HMAC-SHA256' && !this.signingSecret) {
      return false;
    }
    const signaturePayload = `${checkpoint.checkpoint_id}|${checkpoint.tenant_id}|${checkpoint.event_count}|${checkpoint.last_audit_id}|${checkpoint.last_hash}|${checkpoint.created_at}`;
    const expectedSig = this.signingSecret
      ? hmacSha256(this.signingSecret, signaturePayload)
      : sha256(signaturePayload);

    return timingSafeEqualString(checkpoint.signature, expectedSig);
  }
}
