/**
 * Variables that make an otherwise safe command load or run code. Setting one
 * is a hard stop however it is set: in front of a command, by env, by export
 * or declare, or as a plain assignment to a variable already exported.
 */
import { isExecutableGitKey } from "./git.ts"

/** Never harmless, whatever the value. */
const LOADERS = /^(?:(?:LD|DYLD)_[A-Z_]+|GCONV_PATH|BASH_ENV|PROMPT_COMMAND|ZDOTDIR|SHELLOPTS|BASHOPTS)$/
/** Hold a program or a start-up file, so the value decides. */
const PROGRAMS = /^(?:PSQLRC|LESSOPEN|LESSCLOSE|PAGER|MANPAGER|EDITOR|VISUAL|SSH_ASKPASS|GIT_(?:SSH|SSH_COMMAND|EXTERNAL_DIFF|PAGER|EDITOR|SEQUENCE_EDITOR|ASKPASS|PROXY_COMMAND|EXEC_PATH|TEMPLATE_DIR|CONFIG|CONFIG_GLOBAL|CONFIG_SYSTEM|CONFIG_PARAMETERS))$/
const HARMLESS = /^(?:|(?:\/usr)?(?:\/bin\/)?(?:true|false|cat|less|more)(?: -[A-Za-z]+)*|:|\/dev\/null)$/

export const isHarmlessProgram = (value: string): boolean => HARMLESS.test(value)

export function injectsCode(name: string, value: string): boolean {
  if (LOADERS.test(name)) return true
  // Also what people call a deployment target: `ENV=staging` names no start-up file.
  if (name === "ENV") return /[/~.$`]/.test(value)
  if (name === "PS4") return /\$\(|`/.test(value)
  if (/^GIT_CONFIG_KEY_\d+$/.test(name)) return isExecutableGitKey(value) || value.includes("$")
  return PROGRAMS.test(name) && !isHarmlessProgram(value)
}

/**
 * Whether a line may set ENV, the file an interactive shell runs first: it
 * names the variable somewhere other than to read it, in quotes or not.
 */
export const maySetEnv = (line: string): boolean => /\bENV\b/.test(line.replace(/["'\\]/g, "").replace(/\$(?:ENV\b|\{ENV\})/g, ""))

/** Whether a shell's own options, those before its script, make it interactive. */
export function isInteractive(args: string[]): boolean {
  for (let i = 1; i < args.length && args[i]!.startsWith("-"); i++) {
    if (/^-[a-zA-Z]*i/.test(args[i]!)) return true
    if (/^-[a-zA-Z]*[oO]$/.test(args[i]!)) i++   // the option's name follows
  }
  return false
}
