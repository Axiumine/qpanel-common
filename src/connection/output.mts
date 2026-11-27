import type { ConnectionOutput, OutputKind, OutputLanguage } from './types.mjs'

/** One `ConnectionOutput`, with its fields in the order the builders write them. */
export function output(
  id: string,
  kind: OutputKind,
  language: OutputLanguage,
  label: string,
  text: string,
  secret: boolean
): ConnectionOutput {
  return { id, kind, language, label, text, secret }
}
