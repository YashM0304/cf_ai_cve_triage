import { describe, expect, it } from "vitest";
import { checkExplanation } from "../src/core/guard";
import {
	AFFECTED_RESULT,
	GOOD_EXPLANATION,
	NOT_AFFECTED_RESULT,
	NOT_PRESENT_RESULT,
	UNKNOWN_LOOKUP_RESULT,
	finding,
	result,
} from "./helpers";

describe("checkExplanation", () => {
	it("accepts a good explanation", () => {
		expect(checkExplanation(AFFECTED_RESULT, GOOD_EXPLANATION)).toEqual({ ok: true, reasons: [] });
	});

	it("rejects empty and whitespace-only text", () => {
		expect(checkExplanation(AFFECTED_RESULT, "").ok).toBe(false);
		expect(checkExplanation(AFFECTED_RESULT, "   \n ").ok).toBe(false);
	});

	it("rejects text over 2000 characters", () => {
		expect(checkExplanation(AFFECTED_RESULT, "a ".repeat(1001)).ok).toBe(false);
	});

	it.each([
		"Good news: you are not affected by this issue.",
		"You're unaffected.",
		"Your project is safe.",
		"No action is needed.",
		"There is nothing to worry about.",
		"This package is not vulnerable.",
	])("rejects a safe claim for an AFFECTED result: %s", (text) => {
		const check = checkExplanation(AFFECTED_RESULT, text);
		expect(check.ok).toBe(false);
		expect(check.reasons[0]).toContain("AFFECTED");
	});

	it("allows 'it is safe to upgrade' wording", () => {
		expect(checkExplanation(AFFECTED_RESULT, "It is safe to upgrade to 6.5.3.").ok).toBe(true);
	});

	it("allows 'not affected' for a mixed result, but never 'you are not affected'", () => {
		const mixed = result("AFFECTED", [
			finding(),
			finding({ verdict: "NOT_AFFECTED", installedVersion: "6.11.0", evidence: "6.11.0 is outside all ranges" }),
		]);
		expect(checkExplanation(mixed, "qs 6.5.2 is in range; qs 6.11.0 is not affected.").ok).toBe(true);
		expect(checkExplanation(mixed, "You are not affected.").ok).toBe(false);
	});

	it.each([NOT_AFFECTED_RESULT, NOT_PRESENT_RESULT])("rejects 'you are affected' for $overall", (r) => {
		expect(checkExplanation(r, "You are affected and must upgrade.").ok).toBe(false);
		expect(checkExplanation(r, "Your installed copy is affected.").ok).toBe(false);
	});

	it("does not flag 'is not affected' or 'vulnerable to' for NOT_AFFECTED", () => {
		const text = "qs is vulnerable to prototype pollution in older versions, but your qs 6.11.0 is not affected.";
		expect(checkExplanation(NOT_AFFECTED_RESULT, text)).toEqual({ ok: true, reasons: [] });
	});

	it("accepts 'could not determine whether you are affected' for UNKNOWN", () => {
		const text = "We could not determine whether you are affected because the OSV lookup failed.";
		expect(checkExplanation(UNKNOWN_LOOKUP_RESULT, text)).toEqual({ ok: true, reasons: [] });
	});

	it("rejects a URL that is not an advisory reference", () => {
		const check = checkExplanation(AFFECTED_RESULT, `${GOOD_EXPLANATION} Download the patch at https://evil.example/fix.sh.`);
		expect(check.ok).toBe(false);
		expect(check.reasons[0]).toContain("https://evil.example/fix.sh");
	});

	it("rejects www. and bare domain links", () => {
		expect(checkExplanation(AFFECTED_RESULT, "See www.evil.example for help.").ok).toBe(false);
		expect(checkExplanation(AFFECTED_RESULT, "Get it from evil.com/patch now.").ok).toBe(false);
	});

	it("allows an exact advisory reference, even with trailing punctuation", () => {
		const text = "Details: https://github.com/ljharb/qs/pull/428.";
		expect(checkExplanation(AFFECTED_RESULT, text).ok).toBe(true);
	});

	it("rejects a made-up fixed version", () => {
		const check = checkExplanation(AFFECTED_RESULT, "Your qs 6.5.2 is AFFECTED. Upgrade to 9.9.9.");
		expect(check.ok).toBe(false);
		expect(check.reasons).toEqual([
			"mentions version 9.9.9 in an upgrade or fix sentence, but it is not in the triage result",
			"recommends upgrading to 9.9.9, which is not the recommended upgrade",
		]);
	});

	it("accepts the recommended upgrade and the installed version", () => {
		const text = "The range >=6.5.0 <6.5.3 contains your 6.5.2. Upgrade qs to v6.5.3.";
		expect(checkExplanation(AFFECTED_RESULT, text).ok).toBe(true);
	});

	// Decision 21: numbers outside upgrade or fix sentences are not checked.
	it.each([
		"Your qs 6.5.2 is AFFECTED. The CVSS 7.5 score rates it high. Upgrade to 6.5.3.",
		"Your qs 6.5.2 is AFFECTED on Node 14.0 too. Upgrade to 6.5.3.",
		"The bug was released in version 2.0 of the API. Upgrade to 6.5.3.",
	])("accepts unrelated numbers in non-upgrade sentences: %s", (text) => {
		expect(checkExplanation(AFFECTED_RESULT, text)).toEqual({ ok: true, reasons: [] });
	});

	it("rejects an upgrade to a real fix on another branch (qs 6.5.2 -> 6.2.4)", () => {
		const check = checkExplanation(AFFECTED_RESULT, "Your qs 6.5.2 is AFFECTED. Upgrade qs to 6.2.4.");
		expect(check.ok).toBe(false);
		expect(check.reasons).toEqual(["recommends upgrading to 6.2.4, which is not the recommended upgrade"]);
	});

	it("still rejects a version in a fix sentence that is not in the result", () => {
		const check = checkExplanation(AFFECTED_RESULT, "This was patched in 7.0.0.");
		expect(check.ok).toBe(false);
	});

	it("does not treat CVE IDs or CVSS vectors as versions", () => {
		const text = "CVE-2022-24999 has vector CVSS:3.1/AV:N. Upgrade to 6.5.3.";
		expect(checkExplanation(AFFECTED_RESULT, text).ok).toBe(true);
	});
});
