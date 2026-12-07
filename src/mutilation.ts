export type MutilationStrategyApplied = 'Empty Shell' | 'Unexpected EOF' | 'Type Poisoning';

export interface MutationResult {
  mutated: boolean;
  body: string;
  skipReason?: string;
}

export type TypePoisoningResult = MutationResult;

const DEFAULT_MAX_JSON_DEPTH = 64;

/**
 * Strips all project-reserved diagnostic headers (`x-panic-*`, `x-chaos-*`) from
 * upstream responses so an origin server cannot spoof or pollute Gateway telemetry
 * and execution outcome headers.
 */
export function stripReservedDiagnosticHeaders(headers: Headers): void {
  const toDelete: string[] = [];
  headers.forEach((_, key) => {
    const lower = key.toLowerCase();
    if (lower.startsWith('x-panic-') || lower.startsWith('x-chaos-')) {
      toDelete.push(key);
    }
  });
  for (const key of toDelete) {
    headers.delete(key);
  }
}

/**
 * Applies Unexpected EOF truncation simulation.
 * Empty bodies cannot be meaningfully truncated and are skipped rather than marked mutated.
 */
export function applyUnexpectedEof(rawText: string): MutationResult {
  if (rawText.length === 0) {
    return {
      mutated: false,
      body: rawText,
      skipReason: 'Response body is empty'
    };
  }
  const cutIndex = Math.floor(rawText.length * 0.7);
  return {
    mutated: true,
    body: rawText.substring(0, cutIndex) + '\n\n... [ERR_TCP_RESET: CONNECTION_DROPPED_BY_PEER]'
  };
}

function poisonJsonValue(
  value: unknown,
  depth: number,
  maxDepth: number
): { value: unknown; changed: boolean } {
  if (depth > maxDepth) {
    throw new RangeError('JSON nesting depth exceeded');
  }

  if (typeof value === 'number') {
    return { value: `${value}_Poisoned`, changed: true };
  }

  if (typeof value === 'boolean') {
    return { value: String(value), changed: true };
  }

  if (Array.isArray(value)) {
    let changed = false;
    const next = value.map((item) => {
      const res = poisonJsonValue(item, depth + 1, maxDepth);
      if (res.changed) changed = true;
      return res.value;
    });
    return { value: next, changed };
  }

  if (value !== null && typeof value === 'object') {
    let changed = false;
    const record = value as Record<string, unknown>;
    // Use a null-prototype object and Object.defineProperty so special JSON property names
    // (such as "__proto__", "constructor", or "prototype") are preserved as own data properties
    // without triggering prototype chain setters.
    const next: Record<string, unknown> = Object.create(null);
    for (const key of Object.keys(record)) {
      const res = poisonJsonValue(record[key], depth + 1, maxDepth);
      if (res.changed) changed = true;
      Object.defineProperty(next, key, {
        value: res.value,
        enumerable: true,
        writable: true,
        configurable: true
      });
    }
    return { value: next, changed };
  }

  return { value, changed: false };
}

/**
 * Applies JSON Type Poisoning to numeric and boolean values across root primitives,
 * arrays, and nested objects.
 * Only sets `mutated: true` when JSON parsing succeeded, at least one value actually changed,
 * and serialization succeeded.
 */
export function applyTypePoisoning(
  rawText: string,
  maxDepth: number = DEFAULT_MAX_JSON_DEPTH
): TypePoisoningResult {
  let ast: unknown;
  try {
    ast = JSON.parse(rawText);
  } catch {
    return {
      mutated: false,
      body: rawText,
      skipReason: 'Response body is not valid JSON'
    };
  }

  try {
    const poisoned = poisonJsonValue(ast, 0, maxDepth);
    if (!poisoned.changed) {
      return {
        mutated: false,
        body: rawText,
        skipReason: 'No numeric or boolean JSON values to poison'
      };
    }
    const serialized = JSON.stringify(poisoned.value, null, 2);
    return {
      mutated: true,
      body: serialized
    };
  } catch (err) {
    return {
      mutated: false,
      body: rawText,
      skipReason: err instanceof RangeError ? 'JSON nesting depth exceeded' : 'JSON serialization failed'
    };
  }
}

export interface ExecutedFaultResolutionInput {
  failOpenMode: boolean;
  upstreamFailed: boolean;
  syntheticFault?: '502' | '504' | '429' | '444' | 'DROP_444' | null;
  appliedMutilation?: MutilationStrategyApplied | null;
  latencyAdded: number;
}

/**
 * Deterministic 6-tier precedence resolver for `ChaosLog.injectedFault` and `X-Chaos-Executed-Fault`:
 * 1. Scope mismatch (`failOpenMode`): `PASSTHROUGH_UPSTREAM_ERROR` / `PASSTHROUGH`
 * 2. Early-exit gateway synthetic fault: `502` / `504` / `429` / `444` / `DROP_444`
 * 3. Active-policy upstream fetch failure: `UPSTREAM_ERROR`
 * 4. Actual body mutation succeeded: `MUTATION:<Strategy>`
 * 5. Actual latency delay injected (`latencyAdded > 0`): `latency`
 * 6. Active policy matched with zero fault triggered: `NO_FAULT_TRIGGERED`
 */
export function resolveExecutedFault(input: ExecutedFaultResolutionInput): string {
  if (input.failOpenMode) {
    return input.upstreamFailed ? 'PASSTHROUGH_UPSTREAM_ERROR' : 'PASSTHROUGH';
  }

  if (input.syntheticFault) {
    return input.syntheticFault;
  }

  if (input.upstreamFailed) {
    return 'UPSTREAM_ERROR';
  }

  if (input.appliedMutilation) {
    return `MUTATION:${input.appliedMutilation}`;
  }

  if (input.latencyAdded > 0) {
    return 'latency';
  }

  return 'NO_FAULT_TRIGGERED';
}
