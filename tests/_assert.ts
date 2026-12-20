/** Minimal zero-dependency assertion helpers for Deno 2 tests. */

export function assertOk(condition: unknown, message?: string): asserts condition {
  if (!condition) {
    throw new Error(message ?? "Expected condition to be truthy.");
  }
}

export function assertEqual<T>(actual: T, expected: T, message?: string): void {
  if (!Object.is(actual, expected)) {
    throw new Error(
      `${message ? `${message}: ` : ""}Expected ${JSON.stringify(expected)}, got ${
        JSON.stringify(actual)
      }`,
    );
  }
}

export function assertNotEqual<T>(actual: T, unexpected: T, message?: string): void {
  if (Object.is(actual, unexpected)) {
    throw new Error(
      `${message ? `${message}: ` : ""}Expected value not to equal ${JSON.stringify(unexpected)}`,
    );
  }
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!deepEqual(a[i], b[i])) return false;
    }
    return true;
  }
  const keysA = Object.keys(a as Record<string, unknown>);
  const keysB = Object.keys(b as Record<string, unknown>);
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
    if (
      !deepEqual(
        (a as Record<string, unknown>)[k],
        (b as Record<string, unknown>)[k],
      )
    ) {
      return false;
    }
  }
  return true;
}

export function assertDeepEqual(actual: unknown, expected: unknown, message?: string): void {
  if (!deepEqual(actual, expected)) {
    throw new Error(
      `${message ? `${message}: ` : ""}Deep equality failed.\nExpected: ${
        JSON.stringify(expected)
      }\nActual:   ${JSON.stringify(actual)}`,
    );
  }
}

export function assertThrows(
  fn: () => unknown,
  expected?: (new (...args: never[]) => Error) | RegExp,
  message?: string,
): Error {
  let caught: unknown;
  let threw = false;
  try {
    fn();
  } catch (err) {
    threw = true;
    caught = err;
  }
  if (!threw) {
    throw new Error(message ?? "Expected function to throw, but it succeeded.");
  }
  const errObj = caught instanceof Error ? caught : new Error(String(caught));
  if (expected instanceof RegExp) {
    if (!expected.test(errObj.message)) {
      throw new Error(
        `${
          message ? `${message}: ` : ""
        }Expected error message to match ${expected}, got "${errObj.message}"`,
      );
    }
  } else if (typeof expected === "function") {
    if (!(caught instanceof expected)) {
      throw new Error(
        `${
          message ? `${message}: ` : ""
        }Expected error instance of ${expected.name}, got ${errObj.name}: ${errObj.message}`,
      );
    }
  }
  return errObj;
}

export async function assertRejects(
  fn: () => Promise<unknown>,
  expected?: (new (...args: never[]) => Error) | RegExp,
  message?: string,
): Promise<Error> {
  let caught: unknown;
  let threw = false;
  try {
    await fn();
  } catch (err) {
    threw = true;
    caught = err;
  }
  if (!threw) {
    throw new Error(message ?? "Expected async function to reject, but it resolved.");
  }
  const errObj = caught instanceof Error ? caught : new Error(String(caught));
  if (expected instanceof RegExp) {
    if (!expected.test(errObj.message)) {
      throw new Error(
        `${
          message ? `${message}: ` : ""
        }Expected rejection message to match ${expected}, got "${errObj.message}"`,
      );
    }
  } else if (typeof expected === "function") {
    if (!(caught instanceof expected)) {
      throw new Error(
        `${
          message ? `${message}: ` : ""
        }Expected rejection instance of ${expected.name}, got ${errObj.name}: ${errObj.message}`,
      );
    }
  }
  return errObj;
}
