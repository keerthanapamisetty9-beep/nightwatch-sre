import {
  EnvironmentUnavailableError,
  VALIDATION_CAPABILITIES,
  type CapabilityEvidence,
  type SuiteRun,
  type ValidationCapability,
  type ValidationEnvironment,
  type ValidationEnvironmentFactory,
  type ValidationEnvironmentInfo,
} from "./validation-environment.js";

/** Test doubles only. Every one of them is labelled in the environment info it reports. */

function grantAll(basis: CapabilityEvidence["basis"], detail: string): Record<ValidationCapability, CapabilityEvidence> {
  return Object.fromEntries(VALIDATION_CAPABILITIES.map((capability) => [capability, { available: true, basis, detail }])) as Record<
    ValidationCapability,
    CapabilityEvidence
  >;
}

/**
 * Runs suites for real in `base` (normally the local Seatbelt environment) but claims capabilities it lacks, marked
 * `simulated`. Validation through it can at best reach `simulated`, never `passed`.
 */
export function withSimulatedCapabilities(base: ValidationEnvironmentFactory): ValidationEnvironmentFactory {
  return async (context) => {
    const environment = await base(context);
    return {
      ...environment,
      info: {
        ...environment.info,
        description: `${environment.info.description} TEST DOUBLE: capabilities are simulated.`,
        capabilities: grantAll("simulated", "Simulated by a test double; not measured."),
      },
    };
  };
}

/**
 * Stands in for an isolated runner so tests can exercise every suite against candidate code. Commands really run
 * in `base`'s sandbox, but the runner's capabilities are only asserted, so it is not real and validation through it
 * reaches `simulated` at best.
 */
export function asStubIsolatedRunner(base: ValidationEnvironmentFactory): ValidationEnvironmentFactory {
  return async (context) => {
    const environment = await base(context);
    return {
      ...environment,
      info: {
        ...environment.info,
        kind: "isolated-runner",
        real: false,
        description: `TEST DOUBLE standing in for an isolated runner; commands ran in: ${environment.info.description}`,
        capabilities: grantAll("simulated", "Asserted by the isolated-runner test double."),
      },
    };
  };
}

export interface ScriptedEnvironmentOptions {
  readonly results?: Readonly<Record<string, SuiteRun>>;
  readonly capabilities?: Partial<Record<ValidationCapability, boolean>>;
  readonly ran?: string[];
}

export const PASSING_RUN: SuiteRun = {
  exitCode: 0,
  timedOut: false,
  stdout: "# tests 1\n# pass 1\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\n",
  stderr: "",
};

/** Executes nothing: every run returns a scripted result. Reported as simulated and not real. */
export function scriptedEnvironment(options: ScriptedEnvironmentOptions = {}): ValidationEnvironmentFactory {
  return async () => {
    const capabilities = Object.fromEntries(
      VALIDATION_CAPABILITIES.map((capability) => [
        capability,
        { available: options.capabilities?.[capability] ?? true, basis: "simulated", detail: "Scripted test double." },
      ]),
    ) as Record<ValidationCapability, CapabilityEvidence>;
    const info: ValidationEnvironmentInfo = {
      kind: "simulated",
      real: false,
      description: "TEST DOUBLE: scripted results, nothing executed.",
      network: { ipBlocked: true, basis: "simulated", detail: "Scripted test double." },
      capabilities,
    };
    const environment: ValidationEnvironment = {
      info,
      run: async (script) => {
        options.ran?.push(script);
        return options.results?.[script] ?? PASSING_RUN;
      },
      dispose: async () => undefined,
    };
    return environment;
  };
}

/** An environment that cannot be created, as on a non-macOS host or one whose sandbox cannot be proven. */
export function unavailableEnvironment(message: string): ValidationEnvironmentFactory {
  return async () => {
    throw new EnvironmentUnavailableError(message);
  };
}
