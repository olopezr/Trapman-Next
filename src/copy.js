// A copy that holds nothing else. V8 keeps the whole of a long string alive for as long as
// a piece cut from it is in use, so what is remembered about a visitor is copied first:
// otherwise a few hundred long addresses fill the memory.
export const copy = (value, max) => Buffer.from(String(value ?? '').slice(0, max)).toString();
