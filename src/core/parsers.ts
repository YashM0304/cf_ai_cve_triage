// Parsers for uploaded dependency inventories.
// Pure TypeScript, no Cloudflare imports, so it runs in Node tests.
// SECURITY: the uploaded text is untrusted. Every field is type-checked before use,
// and warnings are capped so a huge or hostile file cannot produce a huge response.

import { normalizeName } from "./names";
import type { Component, InventoryFile } from "./types";

// Thrown for files we cannot use. The API route turns it into HTTP 400.
export class InventoryParseError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "InventoryParseError";
	}
}

export interface ParsedInventory {
	file: InventoryFile;
	components: Component[];
}

const MAX_WARNINGS = 50;
// Untrusted text is cut to this length before it goes into a warning.
const MAX_SNIPPET = 120;
// npm package names are at most 214 characters.
const MAX_NPM_NAME = 214;

// Collects warnings, keeping the first MAX_WARNINGS and counting the rest.
class WarningList {
	private items: string[] = [];
	private dropped = 0;

	add(message: string): void {
		if (this.items.length < MAX_WARNINGS) {
			this.items.push(message);
		} else {
			this.dropped++;
		}
	}

	toArray(): string[] {
		if (this.dropped === 0) return [...this.items];
		return [...this.items, `and ${this.dropped} more warnings`];
	}
}

function snippet(text: string): string {
	return text.length > MAX_SNIPPET ? text.slice(0, MAX_SNIPPET) + "..." : text;
}

function isObject(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

// A UTF-8 byte order mark at the start would break JSON.parse and the first requirement name.
function stripBom(text: string): string {
	return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

function makeFile(
	filename: string,
	format: InventoryFile["format"],
	components: Component[],
	warnings: WarningList,
): ParsedInventory {
	return {
		file: {
			filename,
			format,
			complete: format === "package-lock",
			componentCount: components.length,
			warnings: warnings.toArray(),
			uploadedAt: new Date().toISOString(),
		},
		components,
	};
}

// ---------------- package-lock.json ----------------

// "node_modules/a/node_modules/@s/b" -> "@s/b". The installed name is whatever
// follows the LAST "node_modules/". Returns null for paths outside node_modules
// (for example workspace folders like "packages/app").
export function nameFromLockPath(path: string): string | null {
	const marker = "node_modules/";
	const index = path.lastIndexOf(marker);
	// The marker must start a path segment: at the start, or right after "/".
	if (index < 0 || (index > 0 && path[index - 1] !== "/")) return null;
	const name = path.slice(index + marker.length);
	return name === "" ? null : name;
}

function npmComponent(name: string, version: string | null, source: string): Component {
	return { ecosystem: "npm", name: normalizeName("npm", name), version, source };
}

function isUsableNpmName(name: string): boolean {
	return name.length > 0 && name.length <= MAX_NPM_NAME;
}

// lockfileVersion 2 and 3: a flat "packages" map keyed by install path.
// Every installed copy has its own key, so nested copies are kept separately.
function parsePackagesMap(
	filename: string,
	packages: Record<string, unknown>,
	components: Component[],
	warnings: WarningList,
): void {
	let workspaceEntries = 0;

	for (const [path, entry] of Object.entries(packages)) {
		if (path === "") continue; // the root project itself, not a dependency
		if (!isObject(entry)) {
			warnings.add(`Skipped malformed entry: ${snippet(path)}`);
			continue;
		}
		// A link points at another entry (usually a workspace). The target is listed on its own.
		if (entry.link === true) continue;

		const pathName = nameFromLockPath(path);
		if (pathName === null) {
			workspaceEntries++;
			continue;
		}
		// An explicit "name" wins over the path. npm writes it for aliased installs.
		const name = typeof entry.name === "string" ? entry.name : pathName;
		if (!isUsableNpmName(name)) {
			warnings.add(`Skipped entry with an invalid name: ${snippet(path)}`);
			continue;
		}
		const version = typeof entry.version === "string" && entry.version !== "" ? entry.version : null;
		if (version === null) {
			warnings.add(`No version for ${snippet(path)}`);
		}
		// Bundled dependencies (inBundle) are still installed code, so they are kept.
		components.push(npmComponent(name, version, `${filename}: ${path}`));
	}

	if (workspaceEntries > 0) {
		warnings.add(`Skipped ${workspaceEntries} entries outside node_modules (workspace folders)`);
	}
}

// lockfileVersion 1: a nested "dependencies" tree. We walk it and rebuild the
// same "node_modules/a/node_modules/b" paths that v2/v3 use.
// An explicit stack (not recursion) means a very deep tree cannot overflow the call stack.
function parseDependencyTree(
	filename: string,
	root: Record<string, unknown>,
	components: Component[],
	warnings: WarningList,
): void {
	const stack: { prefix: string; deps: Record<string, unknown> }[] = [{ prefix: "", deps: root }];

	while (stack.length > 0) {
		const { prefix, deps } = stack.pop()!;
		for (const [name, entry] of Object.entries(deps)) {
			const path = `${prefix}node_modules/${name}`;
			if (!isObject(entry)) {
				warnings.add(`Skipped malformed entry: ${snippet(path)}`);
				continue;
			}
			if (!isUsableNpmName(name)) {
				warnings.add(`Skipped entry with an invalid name: ${snippet(path)}`);
				continue;
			}
			const version = typeof entry.version === "string" && entry.version !== "" ? entry.version : null;
			if (version === null) {
				warnings.add(`No version for ${snippet(path)}`);
			}
			components.push(npmComponent(name, version, `${filename}: ${path}`));

			if (isObject(entry.dependencies)) {
				stack.push({ prefix: path + "/", deps: entry.dependencies });
			}
		}
	}
}

function parseJson(filename: string, text: string): unknown {
	try {
		return JSON.parse(stripBom(text));
	} catch {
		throw new InventoryParseError(`${filename} is not valid JSON`);
	}
}

export function parsePackageLock(filename: string, text: string): ParsedInventory {
	return parsePackageLockData(filename, parseJson(filename, text));
}

function parsePackageLockData(filename: string, data: unknown): ParsedInventory {
	if (!isObject(data) || typeof data.lockfileVersion !== "number") {
		throw new InventoryParseError(`${filename} is not a package-lock.json file (no lockfileVersion)`);
	}

	const components: Component[] = [];
	const warnings = new WarningList();

	// v2 files contain both "packages" and the old "dependencies"; "packages" is the newer, fuller one.
	if (isObject(data.packages)) {
		parsePackagesMap(filename, data.packages, components, warnings);
	} else if (isObject(data.dependencies)) {
		parseDependencyTree(filename, data.dependencies, components, warnings);
	} else if (data.lockfileVersion > 3) {
		throw new InventoryParseError(`${filename} uses lockfileVersion ${data.lockfileVersion}, which is not supported`);
	}

	if (components.length === 0) {
		warnings.add("The lockfile lists no installed packages");
	}
	return makeFile(filename, "package-lock", components, warnings);
}

// ---------------- requirements.txt ----------------

// PEP 508 name: letters, digits, ".", "_" and "-", starting and ending with a letter or digit.
const PEP508_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;
// Name, optional [extras], then the rest of the line.
const REQUIREMENT_LINE = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$/;
// One version clause such as ">=1.2" or "==2.0.*".
const SPEC_CLAUSE = /^(~=|===|==|!=|<=|>=|<|>)\s*([A-Za-z0-9.*+!_-]+)$/;
// Lines that point at a URL or local path instead of naming a package.
const URL_OR_PATH = /^(?:[a-z][a-z0-9+.-]*:\/\/|git\+|hg\+|svn\+|bzr\+|file:|\.|\/)/i;

// Joins lines ending in "\" with the next one (pip supports this).
// Returns each logical line with the 1-based number of the line it starts on.
function logicalLines(text: string): { lineNo: number; text: string }[] {
	const physical = stripBom(text).split(/\r?\n/);
	const result: { lineNo: number; text: string }[] = [];
	let buffer = "";
	let startLine = 0;
	for (let i = 0; i < physical.length; i++) {
		if (buffer === "") startLine = i + 1;
		const line = physical[i];
		if (line.endsWith("\\")) {
			buffer += line.slice(0, -1) + " ";
			continue;
		}
		result.push({ lineNo: startLine, text: buffer + line });
		buffer = "";
	}
	if (buffer !== "") result.push({ lineNo: startLine, text: buffer });
	return result;
}

// Handles one option line (starts with "-"). Only adds warnings: no packages come from options.
function handleOptionLine(line: string, where: string, warnings: WarningList): void {
	const match = /^(-r|--requirement|-c|--constraint|-e|--editable)(?:\s*=\s*|\s+)?(.*)$/.exec(line);
	if (match === null) return; // other options (--index-url, --hash, ...) do not list packages
	const option = match[1];
	const value = snippet(match[2].trim());
	if (option === "-e" || option === "--editable") {
		warnings.add(`${where}: editable install skipped: ${value}`);
	} else {
		warnings.add(`${where}: included file not followed: ${value}`);
	}
}

export function parseRequirements(filename: string, text: string): ParsedInventory {
	const components: Component[] = [];
	const warnings = new WarningList();

	for (const { lineNo, text: raw } of logicalLines(text)) {
		const where = `line ${lineNo}`;
		// A comment starts at "#" at the line start or after whitespace (pip's rule).
		let line = raw.replace(/(^|\s)#.*$/, "").trim();
		if (line === "") continue;

		if (line.startsWith("-")) {
			handleOptionLine(line, where, warnings);
			continue;
		}
		if (URL_OR_PATH.test(line)) {
			warnings.add(`${where}: URL or local path requirement skipped (no package name): ${snippet(line)}`);
			continue;
		}
		// Per-requirement options such as "--hash=sha256:..." come after the requirement.
		line = line.replace(/\s--.*$/, "").trim();

		const match = REQUIREMENT_LINE.exec(line);
		if (match === null || !PEP508_NAME.test(match[1])) {
			warnings.add(`${where}: not a valid requirement, skipped: ${snippet(line)}`);
			continue;
		}
		const name = normalizeName("PyPI", match[1]);
		let rest = match[2].trim();
		const source = `${filename}: ${where}`;

		// "name @ https://..." is a direct URL reference: the name is known, the version is not.
		if (rest.startsWith("@")) {
			warnings.add(`${where}: ${name} is installed from a URL, version unknown`);
			components.push({ ecosystem: "PyPI", name, version: null, source });
			continue;
		}

		// Drop environment markers such as '; python_version < "3.8"'.
		const semicolon = rest.indexOf(";");
		if (semicolon >= 0) rest = rest.slice(0, semicolon).trim();
		// PEP 508 allows the specifier in parentheses: "name (>=1.0)".
		if (rest.startsWith("(") && rest.endsWith(")")) rest = rest.slice(1, -1).trim();

		if (rest === "") {
			warnings.add(`${where}: ${name} has no version pin`);
			components.push({ ecosystem: "PyPI", name, version: null, source });
			continue;
		}

		const clauses = rest.split(",").map((c) => SPEC_CLAUSE.exec(c.trim()));
		if (clauses.some((c) => c === null)) {
			warnings.add(`${where}: unrecognized version specifier, skipped: ${snippet(line)}`);
			continue;
		}

		// Only a single "==" or "===" clause without a wildcard pins an exact version.
		const only = clauses.length === 1 ? clauses[0]! : null;
		const isExact = only !== null && (only[1] === "==" || only[1] === "===") && !only[2].includes("*");
		if (isExact) {
			components.push({ ecosystem: "PyPI", name, version: only[2], source });
		} else {
			warnings.add(`${where}: ${name} is not pinned to one exact version (${snippet(rest)})`);
			components.push({ ecosystem: "PyPI", name, version: null, source });
		}
	}

	if (components.length === 0) {
		throw new InventoryParseError(`No package requirements found in ${filename}`);
	}
	return makeFile(filename, "requirements", components, warnings);
}

// ---------------- format detection ----------------

// Picks the parser from the filename, and for other .json files, from the content.
export function parseInventory(filename: string, text: string): ParsedInventory {
	const lower = filename.toLowerCase();

	if (lower.endsWith("package-lock.json") || lower.endsWith("npm-shrinkwrap.json")) {
		return parsePackageLock(filename, text);
	}
	if (lower.endsWith(".json")) {
		// Maybe a renamed lockfile. Parse once and check for lockfileVersion.
		const data = parseJson(filename, text);
		if (isObject(data) && "lockfileVersion" in data) {
			return parsePackageLockData(filename, data);
		}
		throw new InventoryParseError(
			`${filename} is not a supported file. Upload package-lock.json (npm) or requirements.txt (PyPI).`,
		);
	}
	if (lower.endsWith(".txt")) {
		return parseRequirements(filename, text);
	}
	throw new InventoryParseError(
		`${filename} is not a supported file. Upload package-lock.json (npm) or requirements.txt (PyPI).`,
	);
}
