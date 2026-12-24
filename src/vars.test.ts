/**
 * literalVariables: which variables a line sets to a literal path that
 * nothing else on the line can change. Each case is parsed by the pinned
 * shfmt, so the shapes are the ones the hook sees.
 */
import { describe, test, expect } from "bun:test"
import { resolve } from "path"
import { existsSync } from "fs"
import { literalVariables, writesUnnamed, ARITHMETIC_TESTS, TRANSFORM, VARIABLE_SET_TEST } from "./vars.ts"
import { extractCommandInfos, extractRedirects, extractPipeTargets } from "./parser.ts"

const bundledShfmt = resolve(import.meta.dir, "..", "bin", "shfmt")
const shfmtBin = existsSync(bundledShfmt) ? bundledShfmt : "shfmt"

function parse(command: string): unknown {
  const r = Bun.spawnSync([shfmtBin, "-ln", "bash", "--tojson"], { stdin: new TextEncoder().encode(command) })
  if (r.exitCode !== 0) throw new Error(`shfmt failed on ${command}: ${r.stderr.toString()}`)
  return JSON.parse(r.stdout.toString())
}

function known(command: string): Record<string, string> {
  return Object.fromEntries([...literalVariables(parse(command))].map(([k, v]) => [k, v.value]))
}

describe("literalVariables", () => {
  test("a bare top-level assignment of a literal absolute path is known", () => {
    expect(known("S=/tmp/x; rm -rf $S")).toEqual({ S: "/tmp/x" })
    expect(known(`S='/tmp/x'; D="/tmp/y"; rm -rf $S $D`)).toEqual({ S: "/tmp/x", D: "/tmp/y" })
    expect(known("A=/tmp/a B=/tmp/b\nrm $A $B")).toEqual({ A: "/tmp/a", B: "/tmp/b" })
    expect(known("S=/tmp/x; printf '%s\\n' Saved; rm -rf $S")).toEqual({ S: "/tmp/x" })
    expect(known(`S=/tmp/x; [[ -d $S ]] && echo "\${a[0]}" "\${a[@]}"; export PATH=$PATH:/x; rm -rf $S`)).toEqual({ S: "/tmp/x" })
    // A command the shell runs as a file is a child process: it cannot write S.
    expect(known("S=/tmp/x; $S/loop.sh a; rm -rf $S")).toEqual({ S: "/tmp/x" })
    expect(known("S=/tmp/x; P=/usr/bin/env; $P true; \"$S\"/a; \${S}/b; command $S/c; rm -rf $S")).toEqual({ S: "/tmp/x", P: "/usr/bin/env" })
    expect(known(`S=/tmp/x; ./$X; "$X"/y; "$X/y"; '/'$X; ~/bin/$X; a/$(b); rm -rf $S`)).toEqual({ S: "/tmp/x" })
    // Quoted, or not an expansion at all: the command is named as written.
    expect(known(`S=/tmp/x; [ -d $S ] && 'ev?l' && "{a,b}" && ec{ho x; rm -rf $S`)).toEqual({ S: "/tmp/x" })
  })

  const unknown: Array<[string, string]> = [
    ["prefix assignment", "S=/tmp/x rm -rf $S"],
    ["inside &&", "true && S=/tmp/x; rm $S"],
    ["inside if", "if true; then S=/tmp/x; fi"],
    ["inside a subshell", "(S=/tmp/x)"],
    ["backgrounded", "S=/tmp/x &"],
    ["negated", "! S=/tmp/x"],
    ["assigned twice", "S=/tmp/x; S=/tmp/x"],
    ["also assigned in a function", "S=/tmp/x; f() { S=/; }"],
    ["also a prefix assignment", "S=/tmp/x; S=/ true"],
    ["appended", "S=/tmp/x; S+=y"],
    ["an array", "S=(/tmp/x)"],
    ["an array element set", "S=/tmp/x; S[1]=/"],
    ["relative", "S=tmp/x"],
    ["tilde", "S=~/x"],
    ["whitespace", "S='/tmp/a b'"],
    ["a glob", "S='/tmp/*'"],
    ["coproc S", "S=/tmp/x; coproc S { cat; }"],
    ["coproc with an expanded name", "S=/tmp/x; coproc $X { cat; }"],
    ["an fd variable redirect", "S=/tmp/x; exec {S}>/tmp/f"],
    ["backslash", "S=/tmp/a\\*"],
    ["an expansion", "S=/tmp/$X"],
    ["a command substitution", "S=$(mktemp -d)"],
    ["for loop variable", "S=/tmp/x; for S in a; do :; done"],
    ["select variable", "S=/tmp/x; select S in a; do :; done"],
    ["read", "S=/tmp/x; read -r S"],
    ["mapfile", "S=/tmp/x; mapfile S"],
    ["getopts", "S=/tmp/x; getopts ab S"],
    ["printf -v", "S=/tmp/x; printf -v S y"],
    ["printf -vS", "S=/tmp/x; printf -vS y"],
    ["printf with an expanded option", "S=/tmp/x; printf $O y"],
    ["read into an expanded name", "S=/tmp/x; read $V"],
    ["declare an expanded name", "S=/tmp/x; declare $V=/"],
    ["a nameref named by an expansion", "S=/tmp/x; declare -n r=$V; r=/"],
    ["an integer variable", "S=/tmp/x; declare -i n; n=S=1"],
    ["arithmetic that names nothing", "S=/tmp/x; X='S=1'; (( X ))"],
    ["$(( )) that names nothing", "S=/tmp/x; echo $((X))"],
    ["a variable array index", "S=/tmp/x; echo ${a[X]}"],
    ["[[ -lt ]] that names nothing", "S=/tmp/x; [[ X -lt 1 ]]"],
    ["unset", "S=/tmp/x; unset S"],
    ["wait -p", "S=/tmp/x; wait -p S"],
    ["export", "S=/tmp/x; export S=/"],
    ["export naked", "S=/tmp/x; export S"],
    ["local", "S=/tmp/x; f() { local S; }"],
    ["nameref", "S=/tmp/x; declare -n r=S"],
    ["builtin read", "S=/tmp/x; builtin read S"],
    ["command -p read", "S=/tmp/x; command -p read S"],
    ["let", "S=/tmp/x; let S=1"],
    ["(( ))", "S=/tmp/x; ((S=1))"],
    ["$(( ))", "S=/tmp/x; echo $((S=1))"],
    ["for (( ))", "S=/tmp/x; for ((S=0; S<1; S++)); do :; done"],
    ["[[ arithmetic ]]", "S=/tmp/x; [[ 1 -eq S=1 ]]"],
    ["array index", "S=/tmp/x; echo ${a[S=1]}"],
    ["${S:=x}", "S=/tmp/x; echo ${S:=/}"],
    ["${S:-x}", "S=/tmp/x; echo ${S:-/}"],
    ["${#S}", "S=/tmp/x; echo ${#S}"],
    ["${!S}", "S=/tmp/x; echo ${!S}"],
    ["eval", "S=/tmp/x; eval true"],
    ["source", "S=/tmp/x; source ./env.sh"],
    ["dot", "S=/tmp/x; . ./env.sh"],
    ["trap", "S=/tmp/x; trap 'S=/' DEBUG"],
    ["alias", "S=/tmp/x; alias rm='S=/ rm'"],
    ["command eval", "S=/tmp/x; command eval true"],
    ["an expanded command name", "S=/tmp/x; $CMD true"],
    ["a brace-expanded command name", "S=/tmp/x; {eval,S=/}"],
    ["a brace with a quoted part", "S=/tmp/x; {eval,'S=/'}"],
    ["a sequence brace", "S=/tmp/x; {a..b}"],
    ["a globbed command name", "S=/tmp/x; ev?l S=/"],
    ["a bracket glob", "S=/tmp/x; [e]val S=/"],
    ["a star glob", "S=/tmp/x; e*l S=/"],
    ["a brace behind command", "S=/tmp/x; command {eval,S=/}"],
    ["an expansion before the slash: $X/foo can split into eval", "S=/tmp/x; $X/foo"],
    ["a braced expansion before the slash", "S=/tmp/x; ${X}/foo"],
    ["a command substitution before the slash", "S=/tmp/x; $(echo eval)/foo"],
    ["a slash only inside a brace", "S=/tmp/x; {eval,/}x"],
    ["a brace with an expansion", "S=/tmp/x; {a,$X}/foo"],
    ["a path through a variable read before it is set", "S=/tmp/x; $P/x; P=/bin"],
    ["a path through a variable assigned twice", "S=/tmp/x; P=/bin; P=/usr/bin; $P/x"],
    ["a path through a relative variable", "S=/tmp/x; P=bin; $P/x"],
    ["a path through ${P:-x}", "S=/tmp/x; P=/bin; ${P:-eval}/x"],
    ["S itself names a command after it is dropped", "S=/tmp/x; $S/x; read S"],
    ["IFS assigned", "IFS=/; S=/tmp/x"],
    ["IFS read", "S=/tmp/x; read -r IFS"],
    ["PWD", "PWD=/tmp/x"],
    ["_", "_=/tmp/x"],
    ["REPLY", "REPLY=/tmp/x"],
    ["BASH_ENV", "BASH_ENV=/tmp/x"],
  ]
  for (const [label, line] of unknown) {
    test(`${label}: ${JSON.stringify(line)} → not known`, () => {
      expect(known(line).S ?? known(line).PWD ?? known(line)._ ?? known(line).REPLY ?? known(line).BASH_ENV).toBeUndefined()
    })
  }
})

test("every form that makes bash evaluate arithmetic can write a variable the text does not name", () => {
  // Each was run in bash 5.3 with X='IFS=5' and changed IFS.
  const forms = [
    "(( X ))", ": $((X))", "for ((X;0;)); do :; done", "[[ X -eq 5 ]]", ": ${a:X}", "declare -i n=X",
    "a[X]=1", "a[X]+=1", "b=([X]=1)", "declare b[X]=1", ": ${a[X]}", ": ${#a[X]}", "P='a[X]'; : ${!P}",
    "[[ -v a[X] ]]", "[[ -v $P ]]", "test -v 'a[X]'", "[ -v 'a[X]' ]", "unset 'a[X]'", "read 'a[X]'", "printf -v 'a[X]' 1",
    "builtin let X", "command let X", ": {q[X]}>/dev/null", "declare 'a[X]=1'", "declare -a 'a=([X]=1)'", "declare -a a='([X]=1)'", "V='([X]=1)'; declare -a a=\"$V\"", "builtin declare -a 'a=([X]=1)'",
    "a=(); declare a=\"$V\"", "a[0]=1; export a=\"$V\"", "read -a a; declare a=\"$V\"", "mapfile a; declare a=\"$V\"", "a=(); declare a='([X]=1)'",
    "coproc a { :; }; declare a=\"$V\"", "coproc { :; }; declare COPROC=\"$V\"", "printf -v 'a[0]' 1; declare a=\"$V\"", "printf '-va[0]' 1; declare a=\"$V\"", "read 'a[0]'; declare a=\"$V\"",
    "read -raa; declare a=\"$V\"", "declare 'a[0]=1'; declare a=\"$V\"", ": ${a[0]:=1}; declare a=\"$V\"", "declare DIRSTACK=\"$V\"", "export 'a[X]=1'", "printf '-va[X]' 1", "P='$((X))'; : ${P@P}",
  ]
  expect(forms.filter((form) => !writesUnnamed(parse(form)))).toEqual([])
  const plain = ["a[0]=1", "b=([1]=x y)", ": ${a[@]} ${!a[@]}", "[[ -v HOME ]]", "test -n x", "read a", "[ -f x ]", "read -p 'Continue? [y/N] ' a", ": ${X@Q}", "export CFLAGS=-march=native", "export PATH=$PATH:/x", "a=(x y); export B=1", "a=(x y); export PATH=$PATH:/x", "export X=\"${X:-} --flag\"", "export X=\"${X%/}/bin\"", "read -r a; export B=$a"]
  expect(plain.filter((form) => writesUnnamed(parse(form)))).toEqual([])
})

test("VARIABLE_SET_TEST is what the pinned shfmt writes for -v", () => {
  expect((parse("[[ -v x ]]") as { Stmts: Array<{ Cmd: { X: { Op: string } } }> }).Stmts[0]!.Cmd.X.Op).toBe(VARIABLE_SET_TEST)
})

test("TRANSFORM is what the pinned shfmt writes for the @ of ${X@P}", () => {
  const arg = (parse(": ${X@P}") as { Stmts: Array<{ Cmd: { Args: Array<{ Parts: Array<{ Exp: { Op: string } }> }> } }> }).Stmts[0]!.Cmd.Args[1]!
  expect(arg.Parts[0]!.Exp.Op).toBe(TRANSFORM)
})

test("ARITHMETIC_TESTS are what the pinned shfmt writes for -eq -ne -le -ge -lt -gt", () => {
  const codes = ["-eq", "-ne", "-le", "-ge", "-lt", "-gt"].map((op) => {
    const ast = parse(`[[ 1 ${op} 2 ]]`) as { Stmts: Array<{ Cmd: { X: { Op: string } } }> }
    return ast.Stmts[0]!.Cmd.X.Op
  })
  expect(new Set<unknown>(codes)).toEqual(new Set(ARITHMETIC_TESTS))
  expect(ARITHMETIC_TESTS.has((parse("[[ a == b ]]") as { Stmts: Array<{ Cmd: { X: { Op: string } } }> }).Stmts[0]!.Cmd.X.Op)).toBe(false)
})

describe("known variables in the words every rule reads", () => {
  function infos(command: string) {
    const ast = parse(command)
    return extractCommandInfos(ast, literalVariables(ast))
  }
  const rm = (command: string) => infos(command).find((c) => c.name === "rm")!

  test("plain reads after the assignment resolve, in every quoting", () => {
    expect(rm(`S=/tmp/x; rm -rf $S "$S" \${S} $S/a "\${S}/b" pre$S`).args)
      .toEqual(["rm", "-rf", "/tmp/x", "/tmp/x", "/tmp/x", "/tmp/x/a", "/tmp/x/b", "pre/tmp/x"])
  })

  test("a command named by a known variable is the command it runs", () => {
    const [psql] = infos(`PSQL=/opt/homebrew/opt/postgresql@17/bin/psql; $PSQL "$DB" -c "SELECT 1"`)
    expect(psql!.name).toBe("psql")
    expect(psql!.args).toEqual(["psql", "$DB", "-c", "SELECT 1"])
    expect(infos("S=/tmp/x; $S/loop.sh a")[0]!.args).toEqual(["loop.sh", "a"])
  })

  test("redirect targets and pipe targets resolve too", () => {
    const ast = parse("F=/tmp/out; SH=/bin/bash; echo x > $F; curl x | $SH")
    const vars = literalVariables(ast)
    expect(extractRedirects(ast, vars).map((r) => r.path)).toEqual(["/tmp/out"])
    expect(extractPipeTargets(ast, vars).map((c) => c.name)).toEqual(["bash"])
  })

  test("a read before the assignment, a single-quoted $S, and ${S:-x} stay unresolved", () => {
    expect(rm("rm -rf $S; S=/tmp/x").args).toEqual(["rm", "-rf", "$S"])
    expect(rm("S=/tmp/x; rm -rf '$S' ${S:-y} $T").args).toEqual(["rm", "-rf", "$S", "$S", "$T"])
  })

  test("without the line's variables nothing resolves", () => {
    expect(extractCommandInfos(parse("S=/tmp/x; rm -rf $S"))[0]!.args).toEqual(["rm", "-rf", "$S"])
  })
})

describe("assignments that start a top-level && chain", () => {
  test("are known, like their own statement", () => {
    expect(known("f=/tmp/x && sed -i '' s/a/b/ $f")).toEqual({ f: "/tmp/x" })
    expect(known("f=/tmp/x && g=/tmp/y && rm $f $g")).toEqual({ f: "/tmp/x", g: "/tmp/y" })
    expect(known("f=/tmp/x g=/tmp/y && rm $f $g")).toEqual({ f: "/tmp/x", g: "/tmp/y" })
    expect(known("f=/tmp/x && rm $f || echo failed")).toEqual({ f: "/tmp/x" })
  })

  const unknown: Array<[string, string]> = [
    ["after a command", "true && f=/tmp/x && rm $f"],
    ["after an assignment that can fail", "g=$(false) && f=/tmp/x && rm $f"],
    ["after ||", "true || f=/tmp/x; rm $f"],
    ["after || inside a chain", "g=/tmp/g || f=/tmp/x && rm $f"],
    ["in a pipe", "f=/tmp/x | rm $f"],
    ["backgrounded chain", "f=/tmp/x && rm $f &"],
    ["negated", "! f=/tmp/x && rm $f"],
    ["inside a subshell", "(f=/tmp/x && rm $f)"],
    ["inside a brace group", "{ f=/tmp/x && rm $f; }"],
    ["assigned again later", "f=/tmp/x && rm $f; f=/"],
  ]
  for (const [label, line] of unknown) {
    test(`${label}: ${JSON.stringify(line)} → not known`, () => {
      expect(known(line).f).toBeUndefined()
    })
  }
})

describe("writesUnnamed with a variable the hook knows", () => {
  const home = new Map([["H", "/Users/x/metamax"]])

  test("an unquoted command word under a known inherited variable runs a file", () => {
    expect(writesUnnamed(parse("$H/scripts/run.sh bun test"))).toBe(true)
    expect(writesUnnamed(parse("$H/scripts/run.sh bun test"), home)).toBe(false)
  })

  test("a line that assigns or writes the inherited variable is unbounded", () => {
    for (const line of ["export H=/tmp/x; $H/scripts/run.sh", "read H; $H/scripts/run.sh", "for H in /a /b; do $H/scripts/run.sh; done", "H=/tmp/x; unset H; $H/scripts/run.sh"]) {
      expect(writesUnnamed(parse(line), home)).toBe(true)
    }
  })

  test("a value that would split or glob is not known", () => {
    expect(writesUnnamed(parse("$H/scripts/run.sh"), new Map([["H", "/a b"]]))).toBe(true)
    expect(writesUnnamed(parse("$H/scripts/run.sh"), new Map([["H", "/a*"]]))).toBe(true)
  })

  test("anything else that makes a line unbounded still does", () => {
    expect(writesUnnamed(parse("eval x; $H/scripts/run.sh"), home)).toBe(true)
  })
})
