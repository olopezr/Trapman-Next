import { createHash } from 'node:crypto';
import { open } from 'node:fs/promises';

export async function openJsonlSnapshot(file) {
  const handle = await open(file, 'r');
  try {
    const info = await handle.stat();
    const prefix = Buffer.alloc(Math.min(4096, info.size));
    if (prefix.length) await handle.read(prefix, 0, prefix.length, 0);
    const firstLineEnd = prefix.indexOf(10);
    const stablePrefix = firstLineEnd >= 0 ? prefix.subarray(0, firstLineEnd + 1) : prefix;
    const fingerprint = createHash('sha256').update(stablePrefix).digest('hex');
    let closed = false;
    return {
      size: info.size,
      fingerprint,
      async *lines(startOffset = 0, maxLineBytes = 8 * 1024 * 1024) {
        if (closed) throw new Error('JSONL snapshot is closed');
        if (!Number.isSafeInteger(startOffset) || startOffset < 0 || startOffset > info.size) throw new Error('invalid JSONL cursor offset');
        if (startOffset === info.size) return;
        // Read by position: a read stream would close the handle when it ends, and the
        // snapshot is read a second time to find where to go on.
        const chunk = Buffer.alloc(64 * 1024);
        let pending = Buffer.alloc(0);
        let offset = startOffset, position = startOffset;
        const tooLong = () => new Error('JSONL record exceeds forwarder line limit');
        while (position < info.size) {
          const { bytesRead } = await handle.read(chunk, 0, Math.min(chunk.length, info.size - position), position);
          if (!bytesRead) break;
          position += bytesRead;
          pending = Buffer.concat([pending, chunk.subarray(0, bytesRead)]);
          // An unterminated final line stays: the writer may still be appending it.
          for (let end = pending.indexOf(10); end >= 0; end = pending.indexOf(10)) {
            if (end + 1 > maxLineBytes) throw tooLong();
            offset += end + 1;
            const line = pending.toString('utf8', 0, end).replace(/\r$/, '');
            pending = pending.subarray(end + 1);
            yield { line, offset };
          }
          if (pending.length > maxLineBytes) throw tooLong();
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
