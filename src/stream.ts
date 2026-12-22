import { Transform } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import { redact, RedactionLimitError, type RedactOptions } from './index.js';

export interface RedactStreamOptions extends RedactOptions {
  /** Maximum buffered multiline record size before the stream fails closed. */
  maxRecordLength?: number;
}

const PEM_BEGIN = /-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----/;
// Any footer closes the record, matching the private_key detector: a key whose
// END line carries the wrong label is still a key.
const PEM_END = /-----END [A-Z0-9 ]{1,60}-----/;

// A line that ends in a field name and its separator, with nothing after it
// (`password:`, `"token" =`): the value may be on the next line, where
// redact() on the whole text would still find it. Tested on the line's end only.
const KEY_THEN_SEPARATOR = /[\p{L}\p{N}_.-]["'\s]*[:=]$/u;
// How many lines may wait for a value (the key line and blank lines after it).
const MAX_HELD_LINES = 8;

const endsInKeyAndSeparator = (line: string): boolean => {
  const end = line.trimEnd();
  const last = end.charCodeAt(end.length - 1);
  return (last === 0x3a || last === 0x3d) && KEY_THEN_SEPARATOR.test(end.slice(-256));
};

export function redactStream(opts: RedactStreamOptions = {}): Transform {
  let carry = '';
  let multiline = '';
  // Lines held back because the last one ends in `key:` or `key=`; they are
  // redacted together with the next line, which may hold the value.
  let held = '';
  let heldLines = 0;
  // A chunk may end inside a multibyte character; the decoder holds those
  // bytes back until the rest arrives instead of printing U+FFFD.
  const decoder = new StringDecoder('utf8');
  const maxRecordLength = opts.maxRecordLength ?? opts.limits?.maxInputLength ?? 16 * 1024 * 1024;

  const processLine = (line: string): string => {
    if (multiline) {
      multiline += line;
      if (multiline.length > maxRecordLength) {
        throw new RedactionLimitError(`Multiline stream record exceeds the configured limit of ${maxRecordLength}.`);
      }
      if (!PEM_END.test(line)) return '';
      const out = redact(multiline, opts);
      multiline = '';
      return out;
    }
    if (held) {
      line = held + line;
      held = '';
    }
    const begin = line.search(PEM_BEGIN);
    if (begin !== -1 && !PEM_END.test(line.slice(begin))) {
      multiline = line;
      heldLines = 0;
      return '';
    }
    if (heldLines < MAX_HELD_LINES && line.length <= maxRecordLength && endsInKeyAndSeparator(line)) {
      held = line;
      heldLines++;
      return '';
    }
    heldLines = 0;
    return redact(line, opts);
  };

  const processCompleteLines = (text: string): string => {
    const data = carry + text;
    const lastNewline = data.lastIndexOf('\n');
    if (lastNewline === -1) {
      if (data.length > maxRecordLength) {
        throw new RedactionLimitError(`Stream line exceeds the configured limit of ${maxRecordLength}.`);
      }
      carry = data;
      return '';
    }
    carry = data.slice(lastNewline + 1);
    const complete = data.slice(0, lastNewline + 1);
    let out = '';
    let start = 0;
    for (let i = 0; i < complete.length; i++) {
      if (complete.charCodeAt(i) !== 10) continue;
      out += processLine(complete.slice(start, i + 1));
      start = i + 1;
    }
    return out;
  };

  return new Transform({
    transform(chunk, _enc, cb) {
      try {
        const text = typeof chunk === 'string' ? chunk : decoder.write(chunk as Buffer);
        cb(null, processCompleteLines(text));
      } catch (error) {
        cb(error as Error);
      }
    },
    flush(cb) {
      try {
        const pending = multiline + held + carry + decoder.end();
        if (!pending) {
          cb(null, '');
          return;
        }
        if (pending.length > maxRecordLength) {
          throw new RedactionLimitError(`Multiline stream record exceeds the configured limit of ${maxRecordLength}.`);
        }
        const begin = pending.search(PEM_BEGIN);
        const hasCompletePem = begin !== -1 && PEM_END.test(pending.slice(begin));
        if (begin === -1 || hasCompletePem) {
          cb(null, redact(pending, opts));
          return;
        }
        const prefix = begin > 0 ? redact(pending.slice(0, begin), opts) : '';
        cb(null, `${prefix}[REDACTED PRIVATE KEY]`);
      } catch (error) {
        cb(error as Error);
      }
    },
  });
}
