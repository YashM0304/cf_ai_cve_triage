import { describe, expect, it } from "vitest";
import { compareNpm, comparePypi, compareVersions, isValidVersion } from "../src/core/versions";

// Helper: each version in the list must sort strictly before the next one.
function expectAscending(compare: (a: string, b: string) => number | null, list: string[]) {
	for (let i = 0; i < list.length - 1; i++) {
		expect(compare(list[i], list[i + 1]), `${list[i]} < ${list[i + 1]}`).toBeLessThan(0);
		expect(compare(list[i + 1], list[i]), `${list[i + 1]} > ${list[i]}`).toBeGreaterThan(0);
	}
}

describe("compareNpm", () => {
	it("orders normal versions numerically, not as strings", () => {
		expect(compareNpm("6.5.2", "6.5.3")).toBeLessThan(0);
		expect(compareNpm("1.10.0", "1.9.0")).toBeGreaterThan(0); // "1.10.0" < "1.9.0" as strings
		expect(compareNpm("6.5.3", "6.5.3")).toBe(0);
	});

	it("puts prereleases before the release", () => {
		expectAscending(compareNpm, ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.1", "1.0.0-beta.2", "1.0.0-rc.1", "1.0.0"]);
	});

	it("returns null for versions semver cannot parse", () => {
		expect(compareNpm("1.0", "1.0.0")).toBeNull();
		expect(compareNpm("2.0.0rc1", "2.0.0")).toBeNull();
		expect(compareNpm("latest", "1.0.0")).toBeNull();
		expect(compareNpm("1.0.0", "")).toBeNull();
	});
});

describe("comparePypi (PEP 440)", () => {
	it("follows the PEP 440 ordering of dev, pre, final and post releases", () => {
		expectAscending(comparePypi, [
			"1.0.dev1",
			"1.0a1.dev1",
			"1.0a1",
			"1.0a2",
			"1.0b2",
			"1.0rc1",
			"1.0",
			"1.0.post1.dev1",
			"1.0.post1",
			"1.0.post2",
			"1.1.dev1",
			"1.1",
		]);
	});

	it("ignores trailing zeros in the release", () => {
		expect(comparePypi("1.0", "1.0.0")).toBe(0);
		expect(comparePypi("1", "1.0.0.0")).toBe(0);
	});

	it("compares numerically where string compare is wrong", () => {
		expect(comparePypi("1.10", "1.9")).toBeGreaterThan(0);
		expect("1.10" < "1.9").toBe(true); // the naive answer is wrong
	});

	it("compares epochs first", () => {
		expect(comparePypi("1!0.1", "2.0")).toBeGreaterThan(0);
		expect(comparePypi("0!2.0", "2.0")).toBe(0);
	});

	it("normalizes alternative spellings", () => {
		expect(comparePypi("1.0-1", "1.0.post1")).toBe(0); // implicit post release
		expect(comparePypi("1.0.0RC1", "1.0rc1")).toBe(0);
		expect(comparePypi("1.0alpha1", "1.0a1")).toBe(0);
		expect(comparePypi("1.0-beta.2", "1.0b2")).toBe(0);
		expect(comparePypi("1.0c1", "1.0rc1")).toBe(0);
		expect(comparePypi("1.0preview1", "1.0rc1")).toBe(0);
		expect(comparePypi("1.0.rev1", "1.0.post1")).toBe(0);
		expect(comparePypi("1.0r", "1.0.post0")).toBe(0);
		expect(comparePypi("1.0a", "1.0a0")).toBe(0);
		expect(comparePypi("1.0-dev", "1.0.dev0")).toBe(0);
		expect(comparePypi("v1.2", "1.2")).toBe(0);
		expect(comparePypi(" 1.2 ", "1.2")).toBe(0);
	});

	it("puts local versions after the public version", () => {
		expect(comparePypi("1.0+local", "1.0")).toBeGreaterThan(0);
		expect(comparePypi("1.0+local", "1.0.post1")).toBeLessThan(0);
		expect(comparePypi("1.0+abc.2", "1.0+abc.10")).toBeLessThan(0); // numeric segments
		expect(comparePypi("1.0+abc", "1.0+1")).toBeLessThan(0); // number sorts after text
		expect(comparePypi("1.0+ubuntu-1", "1.0+ubuntu.1")).toBe(0);
	});

	it("returns null for invalid versions", () => {
		expect(comparePypi("not-a-version", "1.0")).toBeNull();
		expect(comparePypi("1.0", "")).toBeNull();
		expect(comparePypi("1.0.0-beta.1.2", "1.0")).toBeNull();
		expect(comparePypi("==1.0", "1.0")).toBeNull();
	});
});

describe("compareVersions", () => {
	it("dispatches by ecosystem", () => {
		expect(compareVersions("npm", "1.0.0", "2.0.0")).toBeLessThan(0);
		expect(compareVersions("PyPI", "1.0", "1.0.0")).toBe(0);
		expect(compareVersions("npm", "1.0", "1.0.0")).toBeNull(); // not semver
		expect(compareVersions("Go", "1.0.0", "2.0.0")).toBeNull(); // not supported
	});

	it("isValidVersion reflects parsing", () => {
		expect(isValidVersion("npm", "1.2.3")).toBe(true);
		expect(isValidVersion("npm", "1.2")).toBe(false);
		expect(isValidVersion("PyPI", "1.2")).toBe(true);
		expect(isValidVersion("Maven", "1.2")).toBe(false);
	});
});
