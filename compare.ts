/**
 * Orders strings by UTF-16 code units, exactly like `Array.prototype.sort()` without a comparator. Canonical JSON,
 * digests, and recorded file lists depend on this order, so it must never become locale-dependent.
 */
export function compareCodeUnits(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}
