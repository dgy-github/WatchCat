export type WatchCatAssetSize = 24 | 32 | 48 | 64;

export const watchcatAsset = (name: string, size: WatchCatAssetSize = 32): string =>
  `/assets/watchcat/${size}/${name}.png`;
