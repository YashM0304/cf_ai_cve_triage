import type { Ecosystem } from "./types";

// Package names are compared in normalized form so "Django" in an advisory
// matches "django" in requirements.txt.
export function normalizeName(ecosystem: Ecosystem, name: string): string {
	if (ecosystem === "PyPI") {
		// PEP 503: lowercase, and any run of "-", "_" or "." becomes a single "-".
		return name.trim().toLowerCase().replace(/[-_.]+/g, "-");
	}
	// npm names are lowercase already for new packages; lowercase old ones too.
	return name.trim().toLowerCase();
}

// Maps an OSV ecosystem string to one we support, or null.
// OSV uses exactly "npm" and "PyPI".
export function toSupportedEcosystem(osvEcosystem: string): Ecosystem | null {
	if (osvEcosystem === "npm") return "npm";
	if (osvEcosystem === "PyPI") return "PyPI";
	return null;
}
