// Where a forwarder goes on. The event spool drops its oldest records, which rewrites the file:
// a byte offset alone would then send everything again. So the cursor also keeps the id of the
// last event sent.
export async function resumeOffset(snapshot, cursor) {
  const same = cursor.fingerprint === snapshot.fingerprint && cursor.offset >= 0 && cursor.offset <= snapshot.size;
  if (same) return cursor.offset;
  if (typeof cursor.lastId === 'string' && cursor.lastId) {
    const mark = `"id":${JSON.stringify(cursor.lastId)}`;
    for await (const record of snapshot.lines(0)) {
      if (record.line.includes(mark) && parseEvent(record.line)?.id === cursor.lastId) return record.offset;
    }
  }
  // It was dropped, so all that is left is newer. Without a fingerprint nothing was sent yet.
  return 0;
}

// A line cut by a crash is not an event. Skipping it beats stopping at it for good.
export function parseEvent(line) {
  try {
    const event = JSON.parse(line);
    return event && typeof event === 'object' && !Array.isArray(event) ? event : null;
  } catch { return null; }
}
