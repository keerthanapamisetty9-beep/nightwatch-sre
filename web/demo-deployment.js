/* Demo Deployment confirmation flow. No DOM access, so it can be tested offline. */

export const DEMO_DEPLOYMENT_REQUEST = Object.freeze({ service: "checkout-api", version: "1.42.1", environment: "demo" });

export const DEMO_DEPLOYMENT_NOTICE = Object.freeze([
  "This records a DEMO deployment event only.",
  "It does not deploy software or modify a real service.",
  "It does not modify source code.",
  "It does not change existing incidents or investigations.",
  "New investigations may use the new deployment evidence (checkout-api 1.42.1).",
]);

/**
 * idle -> confirming (open) -> idle (cancel) | recording (confirm) -> idle.
 * `record` is only ever called from confirm(), after open().
 */
export function createDemoDeploymentFlow(record) {
  let state = "idle";
  return {
    get state() {
      return state;
    },
    open() {
      if (state === "idle") state = "confirming";
    },
    cancel() {
      if (state === "confirming") state = "idle";
    },
    async confirm() {
      if (state !== "confirming") throw new Error("Open the confirmation step before recording the demo deployment.");
      state = "recording";
      try {
        return await record({ ...DEMO_DEPLOYMENT_REQUEST, confirmed: true });
      } finally {
        state = "idle";
      }
    },
  };
}
