/**
 * Bounded LRU RGBA tile & preview thumbnail cache with deterministic zeroization
 * (`Uint8ClampedArray.fill(0)`) on eviction, dirty invalidation, and purge (Story #97).
 *
 * Security Invariants:
 * - Every evicted, overwritten, invalidated, or purged `Uint8ClampedArray` pixel buffer
 *   is explicitly zeroed via `.fill(0)` before dropping references.
 * - Strictly bounded by both `maxEntries` and `maxBytes`.
 * - Zero `.css` imports so Node `--experimental-strip-types` unit tests import directly.
 */

import { rectsIntersectTwips } from "./lokCoords.ts";
import type { TwipRect } from "./lokIpc.ts";

export interface CachedTileEntry {
  key: string;
  part: number;
  zoomBucket: number;
  rectTwips: TwipRect;
  width: number;
  height: number;
  rgba: Uint8ClampedArray;
  byteLength: number;
}

export interface TileCachePurgeSummary {
  zeroizedTiles: number;
  zeroizedBytes: number;
}

export interface LokTileCacheOptions {
  maxEntries?: number;
  maxBytes?: number;
}

export const DEFAULT_TILE_CACHE_MAX_ENTRIES = 96;
export const DEFAULT_TILE_CACHE_MAX_BYTES = 48 * 1024 * 1024;
export const DEFAULT_PREVIEW_CACHE_MAX_ENTRIES = 64;
export const DEFAULT_PREVIEW_CACHE_MAX_BYTES = 16 * 1024 * 1024;

export class LokTileCache {
  private readonly maxEntries: number;
  private readonly maxBytes: number;
  private readonly entries = new Map<string, CachedTileEntry>();
  private totalBytes = 0;

  constructor(options?: LokTileCacheOptions) {
    const rawMaxEntries =
      options?.maxEntries !== undefined && Number.isFinite(options.maxEntries)
        ? options.maxEntries
        : DEFAULT_TILE_CACHE_MAX_ENTRIES;
    const rawMaxBytes =
      options?.maxBytes !== undefined && Number.isFinite(options.maxBytes)
        ? options.maxBytes
        : DEFAULT_TILE_CACHE_MAX_BYTES;
    this.maxEntries = Math.max(1, Math.floor(rawMaxEntries));
    this.maxBytes = Math.max(1024, Math.floor(rawMaxBytes));
  }

  get size(): number {
    return this.entries.size;
  }

  get byteSize(): number {
    return this.totalBytes;
  }

  get(key: string): CachedTileEntry | undefined {
    const found = this.entries.get(key);
    if (!found) {
      return undefined;
    }
    // Refresh MRU order
    this.entries.delete(key);
    this.entries.set(key, found);
    return found;
  }

  has(key: string): boolean {
    return this.entries.has(key);
  }

  set(entry: CachedTileEntry): TileCachePurgeSummary {
    let zeroizedTiles = 0;
    let zeroizedBytes = 0;
    const actualBytes = entry.rgba.byteLength;

    const existing = this.entries.get(entry.key);
    if (existing) {
      const existingBytes = existing.rgba.byteLength;
      this.entries.delete(entry.key);
      this.totalBytes = Math.max(0, this.totalBytes - existingBytes);
      if (existing.rgba !== entry.rgba) {
        existing.rgba.fill(0);
        zeroizedTiles += 1;
        zeroizedBytes += existingBytes;
      }
    }

    // If single entry exceeds cache byte cap, scrub immediately without retaining
    // (after also removing and zeroing any prior cached entry for the same key).
    if (actualBytes > this.maxBytes) {
      entry.rgba.fill(0);
      zeroizedTiles += 1;
      zeroizedBytes += actualBytes;
      return { zeroizedTiles, zeroizedBytes };
    }

    while (
      this.entries.size >= this.maxEntries ||
      this.totalBytes + actualBytes > this.maxBytes
    ) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      const evicted = this.entries.get(oldestKey);
      this.entries.delete(oldestKey);
      if (evicted) {
        const evictedBytes = evicted.rgba.byteLength;
        this.totalBytes = Math.max(0, this.totalBytes - evictedBytes);
        evicted.rgba.fill(0);
        zeroizedTiles += 1;
        zeroizedBytes += evictedBytes;
      }
    }

    const normalizedEntry: CachedTileEntry = {
      ...entry,
      byteLength: actualBytes,
    };
    this.entries.set(entry.key, normalizedEntry);
    this.totalBytes += actualBytes;
    return { zeroizedTiles, zeroizedBytes };
  }

  invalidateRect(
    part: number | null | undefined,
    rectTwips: TwipRect | null | undefined,
  ): TileCachePurgeSummary {
    let zeroizedTiles = 0;
    let zeroizedBytes = 0;

    const toDelete: string[] = [];
    for (const [key, entry] of this.entries.entries()) {
      const partMatches =
        part === null || part === undefined || entry.part === part;
      if (!partMatches) {
        continue;
      }
      if (
        rectTwips === null ||
        rectTwips === undefined ||
        rectsIntersectTwips(entry.rectTwips, rectTwips)
      ) {
        toDelete.push(key);
      }
    }

    for (const key of toDelete) {
      const evicted = this.entries.get(key);
      this.entries.delete(key);
      if (evicted) {
        const evictedBytes = evicted.rgba.byteLength;
        this.totalBytes = Math.max(0, this.totalBytes - evictedBytes);
        evicted.rgba.fill(0);
        zeroizedTiles += 1;
        zeroizedBytes += evictedBytes;
      }
    }

    return { zeroizedTiles, zeroizedBytes };
  }

  invalidatePart(part: number): TileCachePurgeSummary {
    return this.invalidateRect(part, null);
  }

  purgeAll(): TileCachePurgeSummary {
    let zeroizedTiles = 0;
    let zeroizedBytes = 0;
    for (const entry of this.entries.values()) {
      const entryBytes = entry.rgba.byteLength;
      entry.rgba.fill(0);
      zeroizedTiles += 1;
      zeroizedBytes += entryBytes;
    }
    this.entries.clear();
    this.totalBytes = 0;
    return { zeroizedTiles, zeroizedBytes };
  }
}
