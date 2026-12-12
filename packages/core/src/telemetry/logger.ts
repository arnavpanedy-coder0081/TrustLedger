export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'silent';

const LEVEL_PRIORITY: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
  silent: 100
};

const SENSITIVE_KEY_PARTS = [
  'password',
  'passwd',
  'secret',
  'token',
  'authorization',
  'apikey',
  'api_key',
  'private_key',
  'privatekey',
  'connectionstring',
  'database_url',
  'cookie',
  'ssn',
  'cvv'
];

export function redactDatabaseUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.password) {
      parsed.password = '***';
    }
    return parsed.toString();
  } catch {
    return rawUrl.replace(/(:\/\/[^:]+:)[^@]+(@)/g, '$1***$2');
  }
}

function sanitizeLogValue(val: unknown, depth = 0, seen = new WeakSet<object>()): unknown {
  if (depth > 6) return '[MAX_DEPTH]';
  if (val === null || val === undefined) return val;

  if (typeof val === 'string') {
    let out = val;
    out = out.replace(/(postgres(?:ql)?:\/\/[^:\s]+:)[^@\s]+(@)/gi, '$1***$2');
    out = out.replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED]');
    return out;
  }

  if (val instanceof Error) {
    return {
      name: val.name,
      message: sanitizeLogValue(val.message, depth + 1, seen),
      ...(process.env.NODE_ENV !== 'production' && val.stack ? { stack: val.stack } : {})
    };
  }

  if (typeof val === 'object') {
    if (seen.has(val)) return '[CIRCULAR]';
    seen.add(val);
    if (Array.isArray(val)) {
      const arr = val.map((item) => sanitizeLogValue(item, depth + 1, seen));
      seen.delete(val);
      return arr;
    }
    const obj: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      const normalizedKey = k.toLowerCase().replace(/[_-]/g, '');
      if (SENSITIVE_KEY_PARTS.some((part) => normalizedKey.includes(part.replace(/[_-]/g, '')))) {
        obj[k] = '[REDACTED]';
      } else {
        obj[k] = sanitizeLogValue(v, depth + 1, seen);
      }
    }
    seen.delete(val);
    return obj;
  }

  return val;
}

export interface LoggerOptions {
  level?: LogLevel;
  context?: Record<string, unknown>;
  sink?: (line: string, level: LogLevel) => void;
}

export class StructuredLogger {
  private level: LogLevel;
  private baseContext: Record<string, unknown>;
  private sink: (line: string, level: LogLevel) => void;

  constructor(options: LoggerOptions = {}) {
    const envLevel = (process.env.LOG_LEVEL || '').toLowerCase() as LogLevel;
    this.level = options.level || (LEVEL_PRIORITY[envLevel] ? envLevel : 'info');
    this.baseContext = options.context || {};
    this.sink =
      options.sink ||
      ((line: string, level: LogLevel) => {
        if (level === 'error') {
          console.error(line);
        } else if (level === 'warn') {
          console.warn(line);
        } else {
          console.log(line);
        }
      });
  }

  public withContext(extra: Record<string, unknown>): StructuredLogger {
    return new StructuredLogger({
      level: this.level,
      context: { ...this.baseContext, ...extra },
      sink: this.sink
    });
  }

  public setLevel(level: LogLevel): void {
    this.level = level;
  }

  public debug(message: string, meta?: Record<string, unknown>): void {
    this.emit('debug', message, meta);
  }

  public info(message: string, meta?: Record<string, unknown>): void {
    this.emit('info', message, meta);
  }

  public warn(message: string, meta?: Record<string, unknown>): void {
    this.emit('warn', message, meta);
  }

  public error(message: string, meta?: Record<string, unknown>): void {
    this.emit('error', message, meta);
  }

  private emit(level: LogLevel, message: string, meta?: Record<string, unknown>): void {
    if (LEVEL_PRIORITY[level] < LEVEL_PRIORITY[this.level]) {
      return;
    }

    const record = {
      timestamp: new Date().toISOString(),
      level,
      service: 'trustledger',
      message,
      ...(Object.keys(this.baseContext).length > 0
        ? (sanitizeLogValue(this.baseContext) as Record<string, unknown>)
        : {}),
      ...(meta ? (sanitizeLogValue(meta) as Record<string, unknown>) : {})
    };

    this.sink(JSON.stringify(record), level);
  }
}

export const defaultLogger = new StructuredLogger();
