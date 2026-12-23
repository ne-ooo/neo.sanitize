# Performance Benchmarks - @lpm.dev/neo.sanitize

> Snapshot measured on Node.js v24.22.1 with Vitest v3.2.7 (JSDOM environment)
> on Apple Silicon / macOS. Baseline (`39ab666`) and optimized (`4cb8ee8`)
> measurements were captured in separate `lpm run bench` runs on the same
> machine; `DOMPurify` (`3.4.14`) and `sanitize-html` (`2.12.1`) comparisons
> ran in the same suite. Run `lpm run bench` and `lpm run test:performance` for
> measurements on your own runtime and hardware.

## Bundle Size

Verified by `lpm run test:package` (`scripts/verify-package.mjs`):

| Artifact | Size | Budget |
|---|---:|---:|
| ESM entry (`dist/index.js`, raw minified) | **41,910 B** | `<= 41,984 B` (41 KiB) |
| ESM entry (`dist/index.js`, gzip -9) | **13,559 B** | `<= 15,360 B` (15 KiB) |
| Full `dist/` directory | **275,447 B** | `<= 358,400 B` (350 KiB) |
| Runtime dependencies | **0** | 0 |

## Document Sanitization (`test/benchmarks/sanitization.bench.ts`)

`@lpm.dev/neo.sanitize` and `DOMPurify` are DOM-based sanitizers running against
JSDOM; `sanitize-html` uses `htmlparser2` without a DOM tree.

| Workload | `39ab666` baseline | Optimized `neo.sanitize` | `DOMPurify` | `sanitize-html` | vs `39ab666` | vs `DOMPurify` |
|---|---:|---:|---:|---:|---:|---:|
| Small HTML (~50 chars) | 19,731 ops/s | **44,044 ops/s** | 23,909 ops/s | 215,142 ops/s | **2.23x faster** | **1.84x faster** |
| Medium HTML (~300 chars) | 6,984 ops/s | **9,554 ops/s** | 6,482 ops/s | 59,152 ops/s | **1.37x faster** | **1.47x faster** |
| Large HTML (~1.5 KB) | 1,694 ops/s | **3,209 ops/s** | 2,404 ops/s | 21,666 ops/s | **1.89x faster** | **1.33x faster** |
| HTML with XSS vectors | 15,597 ops/s | **25,863 ops/s** | 16,443 ops/s | 168,320 ops/s | **1.66x faster** | **1.57x faster** |

## High-Volume Batch (1,000 Small HTML Documents)

| Mode | `39ab666` baseline | Optimized `neo.sanitize` | `DOMPurify` | vs `39ab666` | vs `DOMPurify` |
|---|---:|---:|---:|---:|---:|
| Custom options (per call) | 22.35 ops/s | **39.49 ops/s** | 24.06 ops/s | **1.77x faster** | **1.64x faster** |
| Reusable custom policy (`createSanitizer`) | 23.90 ops/s | **44.40 ops/s** | 24.06 ops/s | **1.86x faster** | **1.85x faster** |
| Compiled custom options (`compileSanitizeOptions`) | 24.11 ops/s | **44.60 ops/s** | 24.06 ops/s | **1.85x faster** | **1.85x faster** |

## Adversarial Scaling Shapes

| Workload | `39ab666` baseline | Optimized `neo.sanitize` | Change |
|---|---:|---:|---:|
| Nested denied wrappers, depth 100 | 402.6 ops/s | **531.7 ops/s** | **1.32x faster** |
| Nested denied wrappers, depth 200 | 116.7 ops/s | **158.2 ops/s** | **1.36x faster** |
| Nested denied wrappers, depth 400 | 32.1 ops/s | **44.2 ops/s** | **1.38x faster** |
| One denied wrapper among 10,000 allowed elements | 10.53 ops/s | **12.62 ops/s** | **1.20x faster** |
| Depth-64 CSS functions | 22,521 ops/s | **23,139 ops/s** | ~parity |
| 10,000 safe `srcset` candidates | 790 ops/s | **835 ops/s** | **1.06x faster** |
| Unsafe first `srcset` candidate short-circuit | 7.45M ops/s | **7.60M ops/s** | ~parity |

## Memory & Scaling Gate (`lpm run test:performance`)

`node --expose-gc scripts/verify-performance.mjs` verifies linear scaling and
bounded heap allocation across clean documents, denied wrappers, contextual
parsing, nested CSS, raw-text preflight, bulk filtering, and unsafe URL
short-circuiting:

- `deniedWrapperTimeRatio`: **~0.74–1.00** (zero DOM cloning on the direct string path)
- `deniedWrapperHeapRatio`: **~0.98–1.00** (resolved previous denied-wrapper heap regression)
- `cleanScalingRatio`: **~1.87–2.67** (linear scaling)

## Key Optimizations (`4cb8ee8`)

- **Direct zero-mutation HTML serialization**: Hook-free, non-mXSS string sanitization on standard policies serializes directly from the detached parsed DOM without mutating, cloning, or re-serializing through runtime `innerHTML`, while escaping `<` and `>` inside attributes per current WHATWG HTML §13.3 mXSS hardening.
- **Cached detached inert `Document` reuse**: Reuses one detached inert `Document` per `DOMParser` constructor on the direct string path while allocating a fresh detached container element per parse and preserving live-document rejection and Trusted Types isolation.
- **Allocation-free internal attribute resolution**: Avoids per-attribute result object allocations on non-style attributes and drops unused `dom-clobbering` table imports from the attribute validator entry.
- **Character-code preflight and URL-list scanning**: Uses `charCodeAt` loops and zero-allocation fast paths for already-lowercase ASCII tag names.
