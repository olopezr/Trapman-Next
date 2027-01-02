import { open } from 'node:fs/promises';

const CHUNK = 256 * 1024;

// The last `count` non-empty lines of a file, read from its end: the cost is that of what is
// asked for, not of the whole log.
export async function lastLines(file, count) {
  const handle = await open(file, 'r');
  try {
    let position = (await handle.stat()).size, breaks = 0;
    const chunks = [];
    // Two more line breaks than asked for: the first line read is usually cut.
    while (position > 0 && breaks < count + 2) {
      const chunk = Buffer.alloc(Math.min(CHUNK, position));
      position -= chunk.length;
      await handle.read(chunk, 0, chunk.length, position);
      for (let at = chunk.indexOf(10); at >= 0; at = chunk.indexOf(10, at + 1)) breaks++;
      chunks.unshift(chunk);
    }
    const lines = Buffer.concat(chunks).toString('utf8').split('\n');
    if (position > 0) lines.shift();
    return lines.map((line) => line.replace(/\r$/, '')).filter(Boolean).slice(-count);
  } finally { await handle.close(); }
}
