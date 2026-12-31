// Turns a tool's JSON Schema into form fields and form values back into arguments.
import type { JsonSchema } from "./types";

export type FieldKind = "text" | "integer" | "number" | "boolean" | "select" | "json";
export interface FormField { name: string; kind: FieldKind; required: boolean; description?: string; options?: unknown[]; initial: string }

function typeOf(s: JsonSchema): string | undefined {
  const variants = s.anyOf?.filter((v) => v.type !== "null");
  if (variants?.length === 1) return typeOf(variants[0]!);
  const types = (Array.isArray(s.type) ? s.type : [s.type]).filter((t) => t && t !== "null");
  return types.length === 1 ? types[0] : undefined;
}

export function fieldsOf(schema: JsonSchema | undefined): FormField[] {
  const required = new Set(schema?.required ?? []);
  return Object.entries(schema?.properties ?? {}).map(([name, s]) => {
    const type = typeOf(s);
    const kind: FieldKind = s.enum ? "select" : type === "string" ? "text"
      : type === "integer" || type === "number" || type === "boolean" ? type : "json";
    const d = s.default;
    return {
      name, kind, required: required.has(name), description: s.description, options: s.enum,
      initial: d === undefined || d === null ? "" : typeof d === "string" ? d : JSON.stringify(d),
    };
  });
}

/** Leaves out optional fields that are blank. Throws an Error naming the field when a value does not fit. */
export function toArguments(fields: FormField[], values: Record<string, string>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of fields) {
    const raw = values[f.name] ?? f.initial;
    if (raw === "" && !(f.required && f.kind === "text")) {
      if (f.required) throw new Error(`${f.name} is required`);
      continue;
    }
    if (f.kind === "text") out[f.name] = raw;
    else if (f.kind === "boolean") out[f.name] = raw === "true";
    else if (f.kind === "select") out[f.name] = f.options?.find((o) => String(o) === raw);
    else if (f.kind === "json") {
      try {
        out[f.name] = JSON.parse(raw);
      } catch {
        throw new Error(`${f.name} must be valid JSON`);
      }
    } else {
      const n = Number(raw);
      if (!Number.isFinite(n) || (f.kind === "integer" && !Number.isInteger(n))) throw new Error(`${f.name} must be ${f.kind === "integer" ? "a whole number" : "a number"}`);
      out[f.name] = n;
    }
  }
  return out;
}
