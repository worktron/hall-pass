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

const SHELL = /^(?:.*\/)?(?:sh|bash|zsh|dash|ksh)$/

/**
 * Whether a script sets ENV, to any file name, and starts an interactive
 * shell, which runs that file first: `ENV=x sh -ic ls`, through a wrapper too.
 */
export function feedsInteractiveShell(commands: Array<{ args: string[] }>, assigns: Array<{ name: string; value: string }>): boolean {
  const set = assigns.some(({ name, value }) => name === "ENV" && value !== "") || commands.some(({ args }) => args.some((a) => /^ENV=./.test(a)))
  return set && commands.some(({ args }) => {
    const shell = args.findIndex((a) => SHELL.test(a))
    return shell >= 0 && args.slice(shell + 1).some((a) => /^-[a-zA-Z]*i/.test(a))
  })
}
