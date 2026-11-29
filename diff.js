// A pair of integers copies consecutive records from the previous revision.
// An object supplies one new or changed record. The sequence fixes output order.
globalThis.KeptDiff = (() => {
  function expand(previous, parts) {
    if (!Array.isArray(parts)) throw Error("Invalid rule diff");
    const next = [], used = new Set();
    for (const part of parts) {
      if (!Array.isArray(part)) {
        if (!part || typeof part !== "object") throw Error("Invalid diff record");
        next.push(part);
        continue;
      }
      const [start, count] = part;
      if (part.length !== 2 || !Number.isSafeInteger(start) || !Number.isSafeInteger(count) ||
          start < 0 || count < 1 || count > previous.length - start) throw Error("Invalid diff range");
      for (let i = start; i < start + count; i++) {
        if (used.has(i)) throw Error("Repeated diff range");
        used.add(i);
        next.push(previous[i]);
      }
    }
    return next;
  }
  function adapterRows(patch) {
    return Object.entries(patch.adapters).map(([id, fields]) => ({id, fields}));
  }
  function apply(previous, diff) {
    if (diff?.kind !== "kept-diff-v2" || diff.from !== previous.revision ||
        diff.to !== previous.revision + 1) throw Error("Wrong diff revision");
    const adapters = Object.create(null);
    for (const row of expand(adapterRows(previous), diff.adapters)) {
      if (typeof row.id !== "string" || !Object.hasOwn(row,"fields") || Object.hasOwn(adapters,row.id))
        throw Error("Invalid adapter diff");
      adapters[row.id] = row.fields;
    }
    return {schema:previous.schema, revision:diff.to, upstream:diff.upstream, entries:expand(previous.entries,diff.entries), adapters};
  }
  return {apply, adapterRows};
})();
