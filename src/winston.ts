import { redact, type RedactOptions } from './index.js';

/**
 * A winston format transform. It redacts every enumerable field of the log
 * `info` in place, so winston's own symbol-keyed metadata (level, message)
 * stays intact.
 *
 *   import winston from 'winston';
 *   import { winstonRedact } from 'flare-redact/winston';
 *
 *   const log = winston.createLogger({
 *     format: winston.format.combine(winston.format(winstonRedact())(), winston.format.json()),
 *     transports: [new winston.transports.Console()],
 *   });
 */
export function winstonRedact(opts: RedactOptions = {}) {
  return <T extends object>(input: T): T => {
    const info = input as unknown as Record<string, unknown>;
    // Redact the fields as one object, not one by one: the key-name rule
    // (`password`, `apiKey`) needs the key, and a lone value has none.
    const fields: Record<string, unknown> = {};
    for (const key of Object.keys(info)) fields[key] = info[key];
    const clean = redact(fields, opts) as Record<string, unknown>;
    for (const key of Object.keys(info)) {
      if (Object.prototype.hasOwnProperty.call(clean, key)) info[key] = clean[key];
      else delete info[key];
    }
    // Formats placed after this one read two more things: format.splat()
    // interpolates and merges the raw arguments kept under Symbol.for('splat'),
    // and format.errors() reads the message and stack an Error keeps as
    // non-enumerable properties.
    const meta = info as Record<symbol, unknown>;
    if (Array.isArray(meta[SPLAT])) meta[SPLAT] = redact(meta[SPLAT], opts);
    if (info instanceof Error) {
      for (const key of ['message', 'stack'] as const) {
        if (typeof info[key] === 'string') info[key] = redact(info[key], opts);
      }
    }
    return input;
  };
}

/**
 * The same transform as a ready winston format, for `format.combine`:
 *
 *   format: winston.format.combine(winstonFormat(winston), winston.format.json())
 *
 * winston is passed in so this module does not import it.
 */
export function winstonFormat<F>(winston: { format: (fn: never) => () => F }, opts: RedactOptions = {}): F {
  return winston.format(winstonRedact(opts) as never)();
}

const SPLAT = Symbol.for('splat');
