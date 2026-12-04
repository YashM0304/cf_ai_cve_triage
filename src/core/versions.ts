// Version comparison for the ecosystems we support.
// Every compare function returns a negative number, 0, or a positive number
// (like Array.sort), or null when a version cannot be parsed.
// null must never be treated as "not affected": callers turn it into UNKNOWN.

import semver from "semver";

// ---- npm (Semantic Versioning 2.0.0) ----

// npm lockfiles record full semver versions ("6.5.2", "1.0.0-beta.1"),
// and OSV npm ranges use the SEMVER type, so the semver library is exact here.
export function compareNpm(a: string, b: string): number | null {
	// loose: false rejects sloppy forms like "1.0" or "2.0.0rc1".
	const va = semver.valid(a, { loose: false });
	const vb = semver.valid(b, { loose: false });
	if (va === null || vb === null) return null;
	return semver.compare(va, vb);
}

// ---- PyPI (PEP 440) ----
// We implement PEP 440 ourselves: there is no small, well-known JS library for it,
// and the ordering rules are short enough to write and test directly.
// Spec: https://packaging.python.org/en/latest/specifications/version-specifiers/

// The canonical PEP 440 regex (from the spec appendix), anchored, case-insensitive.
// It accepts the alternative spellings that the spec says to normalize.
const PEP440 = new RegExp(
	"^v?" +
		"(?:(\\d+)!)?" + // 1: epoch, e.g. "1!"
		"(\\d+(?:\\.\\d+)*)" + // 2: release, e.g. "1.2.3"
		"(?:[-_.]?(alpha|beta|preview|pre|a|b|c|rc)[-_.]?(\\d+)?)?" + // 3,4: pre-release
		"(?:-(\\d+)|[-_.]?(post|rev|r)[-_.]?(\\d+)?)?" + // 5: implicit post "1.0-1"; 6,7: post
		"(?:[-_.]?(dev)[-_.]?(\\d+)?)?" + // 8,9: dev
		"(?:\\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?" + // 10: local, e.g. "+ubuntu.1"
		"$",
	"i",
);

interface Pep440 {
	epoch: number;
	release: number[]; // trailing zeros removed, so 1.0 equals 1.0.0
	pre: [number, number] | null; // [rank, number]; rank a=0, b=1, rc=2
	post: number | null;
	dev: number | null;
	local: (number | string)[] | null;
}

// Normalized pre-release spellings: alpha->a, beta->b, c/pre/preview->rc.
const PRE_RANK: Record<string, number> = {
	a: 0,
	alpha: 0,
	b: 1,
	beta: 1,
	c: 2,
	rc: 2,
	pre: 2,
	preview: 2,
};

export function parsePypi(version: string): Pep440 | null {
	const m = PEP440.exec(version.trim());
	if (!m) return null;
	const release = m[2].split(".").map(Number);
	while (release.length > 1 && release[release.length - 1] === 0) release.pop();
	// A missing number after a label means 0: "1.0a" is "1.0a0", "1.0.post" is "1.0.post0".
	const pre: [number, number] | null = m[3] ? [PRE_RANK[m[3].toLowerCase()], Number(m[4] ?? 0)] : null;
	let post: number | null = null;
	if (m[5] !== undefined) post = Number(m[5]);
	else if (m[6] !== undefined) post = Number(m[7] ?? 0);
	const dev = m[8] ? Number(m[9] ?? 0) : null;
	// Local segments: numbers compare as numbers, letters as lowercase text.
	const local = m[10]
		? m[10].split(/[-_.]/).map((s) => (/^\d+$/.test(s) ? Number(s) : s.toLowerCase()))
		: null;
	return { epoch: Number(m[1] ?? 0), release, pre, post, dev, local };
}

// Compare two number arrays element by element; a missing element counts as 0.
function compareNumbers(a: number[], b: number[]): number {
	for (let i = 0; i < Math.max(a.length, b.length); i++) {
		// Use < and > (not subtraction): Infinity - Infinity would be NaN.
		const x = a[i] ?? 0;
		const y = b[i] ?? 0;
		if (x < y) return -1;
		if (x > y) return 1;
	}
	return 0;
}

// Sort keys from the spec. Infinity / -Infinity place "missing" parts correctly.
function preKey(v: Pep440): number[] {
	// "1.0.dev1" (dev only, no pre or post) sorts before "1.0a1".
	if (v.pre === null && v.post === null && v.dev !== null) return [-Infinity];
	// No pre-release: the final release sorts after all its pre-releases.
	if (v.pre === null) return [Infinity];
	return v.pre;
}

function compareLocal(a: Pep440["local"], b: Pep440["local"]): number {
	// A version with a local label sorts after the same version without one.
	if (a === null || b === null) return a === b ? 0 : a === null ? -1 : 1;
	for (let i = 0; i < Math.min(a.length, b.length); i++) {
		const x = a[i];
		const y = b[i];
		if (x === y) continue;
		// Spec: a numeric segment sorts after a text segment.
		if (typeof x !== typeof y) return typeof x === "number" ? 1 : -1;
		return x < y ? -1 : 1;
	}
	// Equal so far: the longer local label sorts later.
	return Math.sign(a.length - b.length);
}

export function comparePypi(a: string, b: string): number | null {
	const x = parsePypi(a);
	const y = parsePypi(b);
	if (x === null || y === null) return null;
	return (
		Math.sign(x.epoch - y.epoch) ||
		compareNumbers(x.release, y.release) ||
		compareNumbers(preKey(x), preKey(y)) ||
		// No post sorts before any post release.
		compareNumbers([x.post ?? -Infinity], [y.post ?? -Infinity]) ||
		// A dev release sorts before the same version without dev.
		compareNumbers([x.dev ?? Infinity], [y.dev ?? Infinity]) ||
		compareLocal(x.local, y.local)
	);
}

// ---- Dispatch ----

export function compareVersions(ecosystem: string, a: string, b: string): number | null {
	if (ecosystem === "npm") return compareNpm(a, b);
	if (ecosystem === "PyPI") return comparePypi(a, b);
	return null;
}

// True when the version parses in that ecosystem's scheme.
export function isValidVersion(ecosystem: string, version: string): boolean {
	return compareVersions(ecosystem, version, version) !== null;
}
