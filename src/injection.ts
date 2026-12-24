/**
 * Variables that make an otherwise safe command load or run code. Setting one
 * is a hard stop however it is set: in front of a command, by env, by export
 * or declare, or as a plain assignment to a variable already exported.
 */
import { isExecutableGitKey } from "./git.ts"

/** Never harmless, whatever the value. */
const LOADERS = /^(?:(?:LD|DYLD)_[A-Z_]+|GCONV_PATH|BASH_ENV|ENV|PROMPT_COMMAND|ZDOTDIR|SHELLOPTS|BASHOPTS)$/
/** Hold a program or a start-up file, so the value decides. */
const PROGRAMS = /^(?:PSQLRC|LESSOPEN|LESSCLOSE|PAGER|MANPAGER|EDITOR|VISUAL|SSH_ASKPASS|GIT_(?:SSH|SSH_COMMAND|EXTERNAL_DIFF|PAGER|EDITOR|SEQUENCE_EDITOR|ASKPASS|PROXY_COMMAND|EXEC_PATH|TEMPLATE_DIR|CONFIG|CONFIG_GLOBAL|CONFIG_SYSTEM|CONFIG_PARAMETERS))$/
const HARMLESS = /^(?:|(?:\/usr)?(?:\/bin\/)?(?:true|false|cat|less|more)(?: -[A-Za-z]+)*|:|\/dev\/null)$/

export const isHarmlessProgram = (value: string): boolean => HARMLESS.test(value)

/**
 * The same for an assignment that stands by itself or is exported. ENV is also
 * what people call a deployment target, so `ENV=staging` counts only when its
 * value looks like the start-up file a shell would read.
 */
export const assignmentInjects = (name: string, value: string): boolean =>
  injectsCode(name, value) && (name !== "ENV" || /[/~.$`]/.test(value))

export function injectsCode(name: string, value: string): boolean {
  if (LOADERS.test(name)) return true
  if (name === "PS4") return /\$\(|`/.test(value)
  if (/^GIT_CONFIG_KEY_\d+$/.test(name)) return isExecutableGitKey(value) || value.includes("$")
  return PROGRAMS.test(name) && !isHarmlessProgram(value)
}
