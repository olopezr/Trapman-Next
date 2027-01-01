import { createHash } from 'node:crypto';
import { open } from 'node:fs/promises';
import { createInterface } from 'node:readline';

export async function openJsonlSnapshot(file) {
  const handle = await open(file, 'r');
  try {
    const info = await handle.stat();
    const prefix = Buffer.alloc(Math.min(4096, info.size));
    if (prefix.length) await handle.read(prefix, 0, prefix.length, 0);
    const firstLineEnd = prefix.indexOf(10);
    const stablePrefix = firstLineEnd >= 0 ? prefix.subarray(0, firstLineEnd + 1) : prefix;
    const fingerprint = createHash('sha256').update(stablePrefix).digest('hex');
    let trailingNewline = false;
    if (info.size) {
      const last = Buffer.alloc(1);
      await handle.read(last, 0, 1, info.size - 1);
      trailingNewline = last[0] === 10;
    }
    let closed = false;
    return {
      size: info.size,
      fingerprint,
      async *lines(startOffset = 0, maxLineBytes = 8 * 1024 * 1024) {
        if (closed) throw new Error('JSONL snapshot is closed');
        if (!Number.isSafeInteger(startOffset) || startOffset < 0 || startOffset > info.size) throw new Error('invalid JSONL cursor offset');
        if (startOffset === info.size) return;
        const stream = handle.createReadStream({ start: startOffset, end: info.size - 1, autoClose: false });
        const reader = createInterface({ input: stream, crlfDelay: Infinity });
        let previous;
        let offset = startOffset;
        try {
          for await (const line of reader) {
            if (previous !== undefined) {
              const bytes = Buffer.byteLength(previous) + 1;
              if (bytes > maxLineBytes) throw new Error('JSONL record exceeds forwarder line limit');
              offset += bytes;
              yield { line: previous, offset };
            }
            previous = line;
          }
          // readline yields an unterminated final line too. Do not advance past it:
          // the writer may still be appending the record and its newline.
          if (trailingNewline && previous !== undefined) {
            const bytes = Buffer.byteLength(previous) + 1;
            if (bytes > maxLineBytes) throw new Error('JSONL record exceeds forwarder line limit');
            offset += bytes;
            yield { line: previous, offset };
          }
        } finally {
          reader.close();
          stream.destroy();
        }
      },
      async close() {
        if (closed) return;
        closed = true;
        await handle.close();
      }
    };
  } catch (error) {
    await handle.close().catch(() => {});
    throw error;
  }
}
