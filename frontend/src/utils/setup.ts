/** A size in words: `4.3 GiB`. */
export function sizeOf(bytes: number): string {
  const mb = bytes / 1048576;
  return mb >= 1024 ? `${(mb / 1024).toFixed(1)} GiB` : mb >= 1 ? `${Math.round(mb)} MiB` : 'under 1 MiB';
}
