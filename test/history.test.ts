import { describe, expect, it } from "vitest";
import { startWithUserMessage } from "../src/core/history";

describe("startWithUserMessage", () => {
	it("drops leading assistant messages", () => {
		const out = startWithUserMessage([
			{ role: "assistant", content: "a1" },
			{ role: "assistant", content: "a2" },
			{ role: "user", content: "u1" },
			{ role: "assistant", content: "a3" },
		]);
		expect(out.map((m) => m.content)).toEqual(["u1", "a3"]);
	});

	it("keeps history that already starts with a user message", () => {
		const input = [
			{ role: "user" as const, content: "u1" },
			{ role: "assistant" as const, content: "a1" },
		];
		expect(startWithUserMessage(input)).toEqual(input);
	});

	it("returns an empty list when there is no user message", () => {
		expect(startWithUserMessage([{ role: "assistant", content: "a1" }])).toEqual([]);
	});
});
