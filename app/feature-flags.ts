/** Allows Omega's model-driven investigation (and the Tirion code specialist it may call) from the app. */
export const INVESTIGATIONS_FLAG = "NIGHTWATCH_ENABLE_INVESTIGATIONS";
/** Allows live monitoring sessions, whose cycles call SonarCloud and the model provider. */
export const LIVE_MONITORING_FLAG = "NIGHTWATCH_ENABLE_LIVE_MONITORING";
/**
 * Lets NightWatch start or resume the monitoring session, investigate eligible incidents, and write the
 * Morning Report without operator clicks. It enables nothing by itself: live monitoring and model-driven
 * investigations still need their own flags, and remediation still needs human approval.
 */
export const AUTOPILOT_FLAG = "NIGHTWATCH_AUTOPILOT";
/** Lets the autopilot investigate demo-fixture incidents too (off by default: demo data stays manual). */
export const AUTOPILOT_INCLUDE_DEMO_FLAG = "NIGHTWATCH_AUTOPILOT_INCLUDE_DEMO";
/** The former combined flag. It no longer enables anything; it is only reported so operators can migrate. */
export const LEGACY_AGENT_RUNS_FLAG = "NIGHTWATCH_ENABLE_AGENT_RUNS";

function flagSet(env: NodeJS.ProcessEnv, name: string): boolean {
  return env[name] === "1";
}

export function investigationsEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return flagSet(env, INVESTIGATIONS_FLAG);
}

export function liveMonitoringEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return flagSet(env, LIVE_MONITORING_FLAG);
}

export function autopilotEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return flagSet(env, AUTOPILOT_FLAG);
}

export function autopilotIncludesDemo(env: NodeJS.ProcessEnv = process.env): boolean {
  return flagSet(env, AUTOPILOT_INCLUDE_DEMO_FLAG);
}

export function legacyAgentRunsFlagSet(env: NodeJS.ProcessEnv = process.env): boolean {
  return env[LEGACY_AGENT_RUNS_FLAG] !== undefined && env[LEGACY_AGENT_RUNS_FLAG] !== "";
}
