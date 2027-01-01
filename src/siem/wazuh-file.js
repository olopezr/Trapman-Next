import { chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { randomUUID } from 'node:crypto';

export async function appendBoundedJsonl(file, content, { maxBytes = 64 * 1024 * 1024 } = {}) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1024 * 1024 || maxBytes > 4096 * 1024 * 1024) {
    throw new Error('maxBytes must be between 1 MiB and 4 GiB');
  }
  const incoming = Buffer.isBuffer(content) ? content : Buffer.from(String(content));
  if (incoming.length > maxBytes) throw new Error('Wazuh JSONL batch exceeds output capacity');
  await mkdir(dirname(file), { recursive: true, mode: 0o750 });
  await chmod(dirname(file), 0o750);
  const current = await readFile(file).catch((error) => error.code === 'ENOENT' ? Buffer.alloc(0) : Promise.reject(error));
  let output = Buffer.concat([current, incoming]);
  if (output.length > maxBytes) {
    const cutoff = output.length - maxBytes;
    const newline = output.indexOf(10, cutoff);
    if (newline < 0) throw new Error('cannot rotate Wazuh JSONL without retaining a complete record');
    output = output.subarray(newline + 1);
  }
  const temp = file + '.' + randomUUID() + '.tmp';
  try {
    await writeFile(temp, output, { mode: 0o640 });
    await chmod(temp, 0o640);
    await rename(temp, file);
  } catch (error) {
    await rm(temp, { force: true }).catch(() => {});
    throw error;
  }
}
