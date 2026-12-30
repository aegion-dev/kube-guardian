/**
 * Import this in a test that needs a desktop screen. jsdom answers media
 * queries for a fixed 1024px one, where the assistant does not dock.
 */
const WIDTH_PX = 1440;

window.matchMedia = (query: string) => {
  const bound = (name: string) => Number(new RegExp(`${name}:\\s*([\\d.]+)px`).exec(query)?.[1] ?? NaN);
  const [min, max] = [bound('min-width'), bound('max-width')];
  const known = !Number.isNaN(min) || !Number.isNaN(max);
  return {
    matches: known && !(WIDTH_PX < min) && !(WIDTH_PX > max),
    media: query,
    addEventListener: () => {},
    removeEventListener: () => {},
  } as unknown as MediaQueryList;
};
