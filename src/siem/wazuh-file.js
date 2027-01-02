import { appendFile, chmod, mkdir, open, rename, rm, stat } from 'node:fs/promises';
import { dirname } from 'node:path';
import { randomUUID } from 'node:crypto';
import { endLine } from '../capture.js';

const CHUNK = 256 * 1024;
// A file that is full is trimmed below its limit, so the next batches are only appended.
const LOW_WATER = 0.9;

// Appends are what Wazuh expects of a log: it follows the file. It is replaced only when
// the file is full, and neither step holds the file in memory.
export async function appendBoundedJsonl(file, content, { maxBytes = 64 * 1024 * 1024 } = {}) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1024 * 1024 || maxBytes > 4096 * 1024 * 1024) {
    throw new Error('maxBytes must be between 1 MiB and 4 GiB');
  }
  const incoming = Buffer.isBuffer(content) ? content : Buffer.from(String(content));
  if (incoming.length > maxBytes) throw new Error('Wazuh JSONL batch exceeds output capacity');
  await mkdir(dirname(file), { recursive: true, mode: 0o750 });
  await chmod(dirname(file), 0o750);
  // A crash in the middle of an append leaves half a line: the next one gets its own.
  await endLine(file);
  const { size } = await stat(file);
  if (size + incoming.length <= maxBytes) {
    await appendFile(file, incoming);
    await chmod(file, 0o640);
    return;
  }

  const keep = Math.max(0, Math.floor(maxBytes * LOW_WATER) - incoming.length);
  const temp = file + '.' + randomUUID() + '.tmp';
  const source = await open(file, 'r');
  let target;
  try {
    target = await open(temp, 'wx', 0o640);
    const chunk = Buffer.alloc(CHUNK);
    // From one byte before what is kept: the oldest record that stays starts after a line break.
    let position = Math.max(0, size - keep - 1), cut = size > keep;
    while (keep && position < size) {
      const { bytesRead } = await source.read(chunk, 0, Math.min(CHUNK, size - position), position);
      if (!bytesRead) break;
      position += bytesRead;
      let data = chunk.subarray(0, bytesRead);
      if (cut) {
        const newline = data.indexOf(10);
        if (newline < 0) continue;
        data = data.subarray(newline + 1);
        cut = false;
      }
      await target.writeFile(data);
    }
    await target.writeFile(incoming);
    await target.close();
    await chmod(temp, 0o640);
    await rename(temp, file);
  } catch (error) {
    await target?.close().catch(() => {});
    await rm(temp, { force: true }).catch(() => {});
    throw error;
  } finally { await source.close(); }
}
