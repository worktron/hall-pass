/**
 * Logged text made safe to print. A command in the audit log can hold escape
 * sequences that move the cursor, recolor or retitle the terminal of whoever
 * reads the report; each control or direction character prints as its code.
 */
export function printable(text: string): string {
  return text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, (c) => `<${c.codePointAt(0)!.toString(16)}>`)
}
