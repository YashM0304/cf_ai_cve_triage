import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
	InventoryParseError,
	nameFromLockPath,
	parseInventory,
	parsePackageLock,
	parseRequirements,
} from "../src/core/parsers";

function fixture(name: string): string {
	return readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8");
}

// Looks up a component by its source string, which is unique per installed copy.
function bySource<T extends { source: string }>(list: T[], source: string): T | undefined {
	return list.find((c) => c.source === source);
}

describe("nameFromLockPath", () => {
	it("takes the name after the last node_modules/", () => {
		expect(nameFromLockPath("node_modules/qs")).toBe("qs");
		expect(nameFromLockPath("node_modules/@babel/core")).toBe("@babel/core");
		expect(nameFromLockPath("node_modules/a/node_modules/@s/b")).toBe("@s/b");
	});

	it("returns null outside node_modules", () => {
		expect(nameFromLockPath("packages/app")).toBeNull();
		expect(nameFromLockPath("foo_node_modules/x")).toBeNull();
	});
});

describe("parsePackageLock (v3)", () => {
	const { file, components } = parsePackageLock("package-lock.json", fixture("package-lock-v3.json"));
	const src = (path: string) => `package-lock.json: ${path}`;

	it("marks the file as a complete package-lock", () => {
		expect(file.format).toBe("package-lock");
		expect(file.complete).toBe(true);
		expect(file.componentCount).toBe(components.length);
		expect(components.every((c) => c.ecosystem === "npm")).toBe(true);
	});

	it("skips the root entry, link entries and workspace folders", () => {
		expect(components.some((c) => c.name === "demo-app")).toBe(false);
		expect(components.some((c) => c.name === "local-lib")).toBe(false);
		expect(file.warnings).toContain("Skipped 1 entries outside node_modules (workspace folders)");
	});

	it("keeps every installed copy with its own source", () => {
		const qs = components.filter((c) => c.name === "qs");
		expect(qs).toHaveLength(2);
		expect(bySource(qs, src("node_modules/qs"))?.version).toBe("6.11.0");
		expect(bySource(qs, src("node_modules/express/node_modules/qs"))?.version).toBe("6.7.0");
	});

	it("handles scoped and nested scoped packages", () => {
		expect(bySource(components, src("node_modules/@babel/core"))?.name).toBe("@babel/core");
		expect(bySource(components, src("node_modules/a/node_modules/@scope/b"))?.name).toBe("@scope/b");
	});

	it("uses the name field over the path, and lowercases names", () => {
		expect(bySource(components, src("node_modules/my-lodash"))?.name).toBe("lodash");
		expect(bySource(components, src("node_modules/LegacyName"))?.name).toBe("legacyname");
	});

	it("keeps bundled dependencies", () => {
		expect(bySource(components, src("node_modules/bundled-dep"))?.version).toBe("0.1.0");
	});

	it("keeps entries without a version as null, with a warning", () => {
		expect(bySource(components, src("node_modules/no-version"))?.version).toBeNull();
		expect(file.warnings).toContain("No version for node_modules/no-version");
	});

	it("uses the real filename in sources", () => {
		const other = parsePackageLock("frontend-package-lock.json", fixture("package-lock-v3.json"));
		expect(other.components[0].source.startsWith("frontend-package-lock.json: ")).toBe(true);
	});
});

describe("parsePackageLock (v1)", () => {
	const { components } = parsePackageLock("package-lock.json", fixture("package-lock-v1.json"));
	const src = (path: string) => `package-lock.json: ${path}`;

	it("walks the nested dependencies tree and builds node_modules paths", () => {
		expect(components).toHaveLength(6);
		expect(bySource(components, src("node_modules/express/node_modules/qs"))?.version).toBe("6.7.0");
		expect(bySource(components, src("node_modules/qs"))?.version).toBe("6.11.0");
		expect(
			bySource(components, src("node_modules/@babel/core/node_modules/@babel/helper/node_modules/deep"))?.version,
		).toBe("3.0.0");
	});
});

describe("parsePackageLock edge cases", () => {
	it("accepts a lockfile with no packages, with a warning", () => {
		const result = parsePackageLock("package-lock.json", '{"lockfileVersion": 3, "packages": {"": {}}}');
		expect(result.components).toHaveLength(0);
		expect(result.file.warnings).toContain("The lockfile lists no installed packages");
	});

	it("rejects invalid JSON", () => {
		expect(() => parsePackageLock("package-lock.json", "{not json")).toThrow(InventoryParseError);
		expect(() => parsePackageLock("package-lock.json", "{not json")).toThrow("not valid JSON");
	});

	it("rejects JSON without lockfileVersion", () => {
		expect(() => parsePackageLock("package-lock.json", '{"name": "x"}')).toThrow(InventoryParseError);
	});

	it("ignores a __proto__ key instead of polluting objects", () => {
		const text = '{"lockfileVersion": 3, "packages": {"__proto__": {"version": "1"}, "node_modules/x": {"version": "1.0.0"}}}';
		const result = parsePackageLock("package-lock.json", text);
		expect(result.components.map((c) => c.name)).toEqual(["x"]);
		expect(({} as Record<string, unknown>).version).toBeUndefined();
	});
});

describe("parseRequirements", () => {
	const { file, components } = parseRequirements("requirements.txt", fixture("requirements.txt"));
	const get = (name: string) => components.find((c) => c.name === name);
	const hasWarning = (text: string) => file.warnings.some((w) => w.includes(text));

	it("marks the file as incomplete requirements", () => {
		expect(file.format).toBe("requirements");
		expect(file.complete).toBe(false);
		expect(components.every((c) => c.ecosystem === "PyPI")).toBe(true);
	});

	it("normalizes names per PEP 503", () => {
		expect(get("django-rest-framework")?.version).toBe("3.14.0");
		expect(get("pyyaml")?.version).toBe("6.0");
	});

	it("strips extras, markers, inline comments and hash options", () => {
		expect(get("requests")?.version).toBe("2.31.0");
		expect(get("flask")?.version).toBe("2.0.1");
		expect(get("hashed")?.version).toBe("1.2.3");
	});

	it("accepts === as an exact pin", () => {
		expect(get("arbitrary")?.version).toBe("1.0+local");
	});

	it("gives null plus a warning for anything that is not an exact pin", () => {
		for (const name of ["numpy", "pandas", "urllib3", "wild", "ranged"]) {
			expect(get(name)?.version).toBeNull();
		}
		expect(hasWarning("line 6: numpy has no version pin")).toBe(true);
		expect(hasWarning("pandas is not pinned")).toBe(true);
		expect(hasWarning("urllib3 is not pinned")).toBe(true);
		expect(hasWarning("wild is not pinned")).toBe(true);
	});

	it("warns about included files and editable installs", () => {
		expect(hasWarning("included file not followed: other-requirements.txt")).toBe(true);
		expect(hasWarning("included file not followed: constraints.txt")).toBe(true);
		expect(hasWarning("editable install skipped")).toBe(true);
	});

	it("handles URL requirements", () => {
		expect(get("direct")?.version).toBeNull();
		expect(hasWarning("direct is installed from a URL")).toBe(true);
		expect(hasWarning("URL or local path requirement skipped")).toBe(true);
	});

	it("skips invalid lines with a warning", () => {
		expect(hasWarning("not a valid requirement")).toBe(true);
	});

	it("records line numbers in sources (CRLF file)", () => {
		expect(get("django-rest-framework")?.source).toBe("requirements.txt: line 2");
		expect(get("pyyaml")?.source).toBe("requirements.txt: line 20");
	});

	it("caps the number of warnings", () => {
		const text = Array.from({ length: 80 }, (_, i) => `pkg${i}`).join("\n");
		const result = parseRequirements("requirements.txt", text);
		expect(result.components).toHaveLength(80);
		expect(result.file.warnings).toHaveLength(51);
		expect(result.file.warnings[50]).toBe("and 30 more warnings");
	});

	it("rejects a file with no requirements", () => {
		expect(() => parseRequirements("requirements.txt", "# only a comment\n\n")).toThrow(InventoryParseError);
	});
});

describe("parseInventory", () => {
	it("detects package-lock.json by name", () => {
		expect(parseInventory("package-lock.json", fixture("package-lock-v3.json")).file.format).toBe("package-lock");
	});

	it("detects a renamed lockfile by content", () => {
		expect(parseInventory("lock-backup.json", fixture("package-lock-v1.json")).file.format).toBe("package-lock");
	});

	it("detects requirements files by .txt", () => {
		expect(parseInventory("requirements-dev.txt", "flask==2.0.1\n").file.format).toBe("requirements");
	});

	it("rejects other JSON files", () => {
		expect(() => parseInventory("package.json", '{"name": "x"}')).toThrow(InventoryParseError);
	});

	it("rejects invalid JSON", () => {
		expect(() => parseInventory("data.json", "[1, 2")).toThrow("not valid JSON");
	});

	it("rejects unsupported file types", () => {
		expect(() => parseInventory("Pipfile.lock.yaml", "x")).toThrow("not a supported file");
	});
});
