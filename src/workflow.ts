// The Cloudflare Workflow for one vulnerability lookup.
//
// A Workflow is a durable, multi-step job. Each step.do(...) call is a step:
// its result is saved, and a failing step is retried on its own without
// re-running the steps before it. One instance runs per lookup; the Worker
// starts it with env.TRIAGE_WORKFLOW.create({ id: runId, params }).
// Docs: https://developers.cloudflare.com/workflows/build/workers-api/
//
// This class is only wiring. The steps themselves live in src/core/pipeline.ts
// as plain functions, so they can be tested in Node with fakes.

import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import { NonRetryableError } from "cloudflare:workflows";
import { parseRunParams, runTriagePipeline, type RunParams, type StepRunner } from "./core/pipeline";

export class TriageWorkflow extends WorkflowEntrypoint<Env, RunParams> {
	// Cloudflare calls run() once per instance. If the instance is restarted
	// (for example after a crash), run() starts again from the top, and every
	// step that already finished returns its saved result instead of running.
	async run(event: WorkflowEvent<RunParams>, step: WorkflowStep) {
		const params = parseRunParams(event.payload);
		if (params === null) {
			// NonRetryableError ends the instance immediately, without retries.
			throw new NonRetryableError("invalid workflow parameters");
		}

		// Adapts step.do to the small StepRunner interface the pipeline uses.
		// The cast is needed because step.do requires a serializable result type,
		// which the generic T cannot prove. Every step returns plain data.
		const runner: StepRunner = {
			do: <T>(name: string, config: Parameters<StepRunner["do"]>[1], fn: () => Promise<T>) => {
				const callback = fn as () => Promise<Rpc.Serializable<T>>;
				return (config ? step.do(name, config, callback) : step.do(name, callback)) as Promise<T>;
			},
		};

		// The session's Durable Object, reached by name like in the Worker.
		// this.env holds the same bindings as the Worker's env.
		const session = this.env.SESSIONS.getByName(params.sessionId);

		return runTriagePipeline(params, runner, {
			store: {
				setRunStatus: (runId, status, error) => session.setRunStatus(runId, status, error ?? null),
				getComponentsByNames: (packages) => session.getComponentsByNames(packages),
				saveVerdict: (runId, result) => session.saveVerdict(runId, result),
				saveExplanation: (runId, status, text, issues) => session.saveExplanation(runId, status, text, issues),
				finishRun: (runId, message) => session.finishRun(runId, message),
			},
			ai: this.env.AI,
			model: this.env.LLM_MODEL,
			// Wrapped so fetch is always called as a plain function (Workers
			// throws "Illegal invocation" if fetch is called as a method of another object).
			fetchFn: (input, init) => fetch(input, init),
			now: () => new Date(),
			log: (message, error) => console.error(message, error),
		});
	}
}
