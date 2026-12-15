import type { ParsedPackage } from '@/src/types/vulnlens';

export interface WasmEngineInfo {
  runtime: 'RUST_WASM' | 'TYPESCRIPT_NATIVE';
  version: string;
  detail: string;
}

interface VulnLensWasmModule {
  default: () => Promise<void>;
  engine_version_wasm: () => string;
  compare_semver_wasm: (a: string, b: string) => number;
  parse_pom_xml_wasm: (content: string, filename: string) => string;
  parse_requirements_txt_wasm: (content: string, filename: string) => string;
  parse_dockerfile_wasm: (content: string, filename: string) => string;
}

let loadedWasm: VulnLensWasmModule | null = null;
let engineInfo: WasmEngineInfo = {
  runtime: 'TYPESCRIPT_NATIVE',
  version: 'TypeScript Core (WASM ready)',
  detail:
    'Rust/WASM crate is ready under rust-engine/. Runs via Rust WASM automatically when compiled with `npm run build:wasm` or GitHub Actions CI.',
};

/**
 * Attempts to dynamically load the compiled Rust WebAssembly bundle from /wasm/vulnlens_wasm.js
 * when built by GitHub Actions (`wasm-pack build --target web --out-dir ../public/wasm`).
 * Falls back cleanly to the native TypeScript engine in Node-only dev sandboxes.
 */
export async function initRustWasmEngine(): Promise<WasmEngineInfo> {
  if (loadedWasm) return engineInfo;
  if (typeof window === 'undefined') return engineInfo;

  try {
    const wasmJsUrl = `${import.meta.env.BASE_URL || '/'}wasm/vulnlens_wasm.js`;
    // Dynamic runtime import bypasses Vite static bundling when /public/wasm is built by CI
    const mod = (await import(/* @vite-ignore */ wasmJsUrl)) as unknown as VulnLensWasmModule;
    if (typeof mod?.default === 'function') {
      await mod.default();
      loadedWasm = mod;
      const ver =
        typeof mod.engine_version_wasm === 'function'
          ? mod.engine_version_wasm()
          : 'vulnlens-rust-wasm';
      engineInfo = {
        runtime: 'RUST_WASM',
        version: ver,
        detail: 'Running native compiled Rust WebAssembly parser & SemVer core in-browser.',
      };
    }
  } catch {
    // Expected when rustc/wasm-pack has not built public/wasm yet; TypeScript engine handles seamlessly
  }

  return engineInfo;
}

export function getActiveEngineInfo(): WasmEngineInfo {
  return engineInfo;
}

export function tryParsePomWithWasm(content: string, filename: string): ParsedPackage[] | null {
  if (!loadedWasm) return null;
  try {
    return JSON.parse(loadedWasm.parse_pom_xml_wasm(content, filename)) as ParsedPackage[];
  } catch {
    return null;
  }
}

export function tryParseRequirementsWithWasm(
  content: string,
  filename: string
): ParsedPackage[] | null {
  if (!loadedWasm) return null;
  try {
    return JSON.parse(
      loadedWasm.parse_requirements_txt_wasm(content, filename)
    ) as ParsedPackage[];
  } catch {
    return null;
  }
}

export function tryParseDockerfileWithWasm(content: string, filename: string): ParsedPackage[] | null {
  if (!loadedWasm) return null;
  try {
    return JSON.parse(loadedWasm.parse_dockerfile_wasm(content, filename)) as ParsedPackage[];
  } catch {
    return null;
  }
}
