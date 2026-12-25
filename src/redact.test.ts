// Key-shaped text blanked out of what the audit log and the diagnostic log keep.
// If this regressed, a key typed into a command would sit in the log in plain
// text for as long as the archives are kept. The cases are metamax's
// (server/lib/redact-secrets.test.ts), as the rules are.
//
// Every key here is made up and assembled at run time, so no key-shaped string
// sits in the repository. Assertions compare whole strings or booleans and
// never print a key: a failing test names the case, not the value.
import { describe, expect, test } from 'bun:test'
import { mkdtempSync, readFileSync, rmSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { createDiag } from './diag'
import { REDACTED, redactSecrets, redactedStart } from './redact'
import { detectSecret } from './secrets'

const run = (alphabet: string, n: number): string => Array.from({ length: n }, (_, i) => alphabet[(i * 7 + 3) % alphabet.length]).join('')
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
const URLSAFE = ALNUM + '_-'
const B64 = ALNUM + '+/'

/** One made-up token per shape, in today's format. */
const TOKENS: Record<string, string> = {
  'Anthropic API key': ['sk', 'ant', 'api03', run(URLSAFE, 93) + 'AA'].join('-'),
  'Anthropic user key': ['sk', 'ant', 'usr', run(URLSAFE, 95)].join('-'),
  'Anthropic admin key': ['sk', 'ant', 'admin01', run(URLSAFE, 93)].join('-'),
  'OpenAI project key': ['sk', 'proj', run(URLSAFE, 120)].join('-'),
  'OpenAI legacy key': ['sk', run(ALNUM, 48)].join('-'),
  'GitHub personal token': 'ghp' + '_' + run(ALNUM, 36),
  'GitHub OAuth token': 'gho' + '_' + run(ALNUM, 36),
  'GitHub fine-grained token': 'github' + '_pat_' + run(ALNUM + '_', 82),
  // The 2026 stateless app token: app id, underscore, a JWT with two dots.
  'GitHub app token': 'ghs' + '_' + '123456_' + [run(URLSAFE, 36), run(URLSAFE, 300), run(URLSAFE, 86)].join('.'),
  // Base64 with + / and padding, as 1Password's own example is.
  '1Password service account token': 'ops' + '_' + 'eyJ' + run(B64, 320) + '==',
  'Slack bot token': ['xoxb', '1234567890', '1234567890123', run(ALNUM, 24)].join('-'),
  'Slack app token': ['xapp', '1', 'A0123456789', run(ALNUM, 40)].join('-'),
  'Google API key': 'AI' + 'za' + run(URLSAFE, 35),
  'Google OAuth token': 'ya' + '29.' + run(URLSAFE, 150),
  'Google client secret': 'GOC' + 'SPX-' + run(URLSAFE, 28),
  'Stripe live key': 'sk' + '_live_' + run(ALNUM, 99),
  'Stripe webhook secret': 'wh' + 'sec_' + run(ALNUM, 32),
  'Clerk secret key': 'sk' + '_test_' + run(ALNUM, 40),
  'AWS access key id': 'AK' + 'IA' + run('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 16),
  'AWS temporary key id': 'AS' + 'IA' + run('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 16),
}

describe('redactSecrets: a key is blanked whole, by its prefix', () => {
  for (const [name, token] of Object.entries(TOKENS)) {
    test(`${name}, alone and inside a command`, () => {
      expect(redactSecrets(token) === REDACTED).toBe(true)
      const cmd = `curl -s -H 'x-api-key: ${token}' https://example.com/v1 && echo ${token}; FOO=${token} bun run x`
      const out = redactSecrets(cmd)
      expect(out.includes(token.slice(8))).toBe(false)
      expect(out.startsWith("curl -s -H 'x-api-key: [redacted]' https://example.com/v1 && echo [redacted]; FOO=[redacted] bun run x")).toBe(true)
    })
  }

  test('a key the log cut partway through is still blanked, fragment and all', () => {
    for (const [name, token] of Object.entries(TOKENS)) {
      if (name === 'OpenAI legacy key' || name.startsWith('AWS')) continue // their shape needs the length
      const cut = `export X=1 && echo ${token.slice(0, 12)}`
      expect([name, redactSecrets(cut) === 'export X=1 && echo [redacted]']).toEqual([name, true])
    }
  })

  test('the bare Anthropic prefix, as a grep pattern writes it, is blanked too', () => {
    expect(redactSecrets(`grep -c '${'sk-ant-'}api03-\\|${'sk-ant-'}usr-' log`)).toBe(`grep -c '[redacted]\\|[redacted]' log`)
  })
})

describe('redactSecrets: the other shapes', () => {
  test('a private key block, PGP or PEM, ended or cut off', () => {
    const body = run(B64, 200)
    expect(redactSecrets(`cat <<EOF\n-----BEGIN RSA PRIVATE KEY-----\n${body}\n-----END RSA PRIVATE KEY-----\nEOF`)).toBe(`cat <<EOF\n${REDACTED}\nEOF`)
    expect(redactSecrets(`echo '-----BEGIN PGP PRIVATE KEY BLOCK-----\n${body}`)).toBe(`echo '${REDACTED}`)
  })

  test('a bearer token keeps the word, in any case', () => {
    const tok = run(URLSAFE + '.', 40)
    expect(redactSecrets(`curl -H "Authorization: Bearer ${tok}" x`)).toBe('curl -H "Authorization: Bearer [redacted]" x')
    expect(redactSecrets(`curl -H 'authorization: bearer ${tok}' x`)).toBe("curl -H 'authorization: bearer [redacted]' x")
  })

  test('a password in a web address keeps the user name', () => {
    expect(redactSecrets(`git push https://anthony:${run(ALNUM, 20)}@github.com/o/r.git`)).toBe('git push https://anthony:[redacted]@github.com/o/r.git')
    expect(redactSecrets(`psql postgres://app:${run(ALNUM, 12)}@localhost:5432/db`)).toBe('psql postgres://app:[redacted]@localhost:5432/db')
  })

  test('a Slack webhook address loses its path', () => {
    expect(redactSecrets(`curl https://hooks.slack.com/services/T0/B0/${run(ALNUM, 24)} -d x`)).toBe('curl https://hooks.slack.com/services/[redacted] -d x')
  })

  test('a value named as a secret is blanked, the name kept', () => {
    const v = run(ALNUM, 16)
    expect(redactSecrets(`GODADDY_API_SECRET=${v} bun x`)).toBe('GODADDY_API_SECRET=[redacted] bun x')
    expect(redactSecrets(`export DB_PASSWORD="${v}"`)).toBe('export DB_PASSWORD="[redacted]"')
    expect(redactSecrets(`curl 'https://x.test/?api_key=${v}&q=1'`)).toBe("curl 'https://x.test/?api_key=[redacted]&q=1'")
    expect(redactSecrets(`--token=${v}`)).toBe('--token=[redacted]')
    expect(redactSecrets(`curl -H 'x-api-key: ${run(ALNUM, 32)}' x`)).toBe("curl -H 'x-api-key: [redacted]' x")
    expect(redactSecrets(`TWILIO_AUTH_TOKEN: ${run(ALNUM, 32)}`)).toBe('TWILIO_AUTH_TOKEN: [redacted]')
  })

  test('a token-shaped value after a flag that names a secret and a space is blanked, the flag kept', () => {
    const v = run(ALNUM, 32)
    expect(redactSecrets(`curl --api-key ${v} https://example.com`)).toBe('curl --api-key [redacted] https://example.com')
    expect(redactSecrets(`tool --token  '${v}' run`)).toBe("tool --token  '[redacted]' run")
    expect(redactSecrets(`mysql --password ${run(URLSAFE, 20)} db`)).toBe('mysql --password [redacted] db')
  })

  test('after a flag and a space, a path, a variable, a reference or a short word stays', () => {
    for (const s of [
      'gh auth token --user worktron',
      'tool --key-file ~/keys/service-account.json',
      'tool --key-file ./config/service-account.json',
      'curl --api-key $API_KEY https://example.com',
      'op read --token op://agents/GoDaddy API/key',
      'git config --get user.signingkey',
      'jq --arg key name file.json',
    ]) expect(redactSecrets(s)).toBe(s)
  })

  test('after a colon only a token-shaped value is blanked: prose and labels stay', () => {
    // hall-pass's own reasons, and a script printing facts about a key.
    for (const s of ['secret: GitHub token', 'secret: private key', 'keyLength: 64, keyLines: 3', 'secrets: none found']) expect(redactSecrets(s)).toBe(s)
  })

  test('a review finding id after a thread named for keys stays; anything longer than the id is blanked', () => {
    for (const s of ['back-forward-keys: 20261215123456-1', 'back-forward-keys: 20261215123456-1, 20261215123456-12']) expect(redactSecrets(s)).toBe(s)
    expect(redactSecrets(`api-key: 20261215123456-1${run(ALNUM, 8)}`)).toBe('api-key: [redacted]')
    expect(redactSecrets('api-key: 20261215123456-1.5')).toBe('api-key: [redacted]')
    expect(redactSecrets('api-key: 202612151234567890')).toBe('api-key: [redacted]')
    expect(redactSecrets("curl -H 'x-api-key: 20261215123456-12345678901234567890'")).toBe("curl -H 'x-api-key: [redacted]'")
    expect(redactSecrets('api-key: 20261215123456-1234')).toBe('api-key: [redacted]')
    expect(redactSecrets('api-key: 98765432109876-1')).toBe('api-key: [redacted]')
  })
})

describe('redactSecrets: what is not a key stays as it is', () => {
  test('a variable or a 1Password reference is where a secret lives, not the secret', () => {
    for (const s of [
      'ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY bun run dev',
      'export GH_TOKEN="$(gh auth token --user worktron)"',
      'SECRET=op://agents/GoDaddy API/secret op run -- x',
      'curl -H "Authorization: Bearer $TOKEN" x',
    ]) expect(redactSecrets(s)).toBe(s)
  })

  test('ordinary commands are untouched', () => {
    for (const s of [
      'git push origin main',
      'pip install scikit-learn sk-learn',
      'bun test server/live/approvals.test.ts',
      'cd /Users/x/.metamax/worktrees/metamax/task-list && git status',
      'gh pr view 12 --json title',
      'op read op://agents/GoDaddy API/key',
    ]) expect(redactSecrets(s)).toBe(s)
  })

  test('blanking twice changes nothing more', () => {
    const once = redactSecrets(`ANTHROPIC_API_KEY=${TOKENS['Anthropic API key']} x`)
    expect(redactSecrets(once)).toBe(once)
  })
})

describe('redactSecrets: a quote or spaces between the name and the value', () => {
  const v = run(ALNUM, 32)

  test('a JSON body, its quotes escaped or not', () => {
    expect(redactSecrets(`curl -d '{"auth_token": "${v}"}' x`)).toBe(`curl -d '{"auth_token": "[redacted]"}' x`)
    expect(redactSecrets(`curl -d "{\\"api_key\\":\\"${v}\\"}" x`)).toBe('curl -d "{\\"api_key\\":\\"[redacted]\\"}" x')
  })

  test('an assignment with spaces', () => {
    expect(redactSecrets(`python3 -c 'API_KEY = "${v}"'`)).toBe(`python3 -c 'API_KEY = "[redacted]"'`)
  })

  test('a short value, code and a reference stay', () => {
    for (const s of ['{"key": "name"}', 'sort(key = lambda x: x[0])', 'const token = readToken()', '{"token": "op://agents/GoDaddy API/key"}']) expect(redactSecrets(s)).toBe(s)
  })
})

test('a key right after a typed \\n is blanked', () => {
  expect(redactSecrets(`printf 'x\\n${TOKENS['Anthropic API key']}' > f`)).toBe("printf 'x\\n[redacted]' > f")
})

test('a command sent as a list of words is read as text, not an error', () => {
  expect(redactedStart(['bash', '-lc', 'ls'], 80)).toBe('bash,-lc,ls')
})

test('a log line cut short keeps no start of a key', () => {
  const lead = 'curl https://api.example.com/v1/items --api-key '
  expect(redactedStart(`${lead}${run(ALNUM, 32)}`, lead.length + 10)).toBe(`${lead}[redacted]`)
  expect(redactedStart(`PASSWORD="alpha ${'secret '.repeat(1_000)}"; ls`, 200)).toBe('PASSWORD="[redacted]"; ls')
})

describe('redactSecrets: what the first review found', () => {
  const v = run(ALNUM, 32)

  test('a value in escaped quotes is blanked, a variable in them stays', () => {
    expect(redactSecrets(`ssh host "export TWILIO_AUTH_TOKEN=\\"${v}\\"; run"`)).toBe('ssh host "export TWILIO_AUTH_TOKEN=\\"[redacted]\\"; run"')
    expect(redactSecrets('ssh host "TOKEN=\\"\\$TOKEN\\" run"')).toBe('ssh host "TOKEN=\\"\\$TOKEN\\" run"')
  })

  test('a quoted value is blanked to its closing quote, spaces and punctuation included', () => {
    expect(redactSecrets("DB_PASSWORD='ab&Kd93 jf;Lq2x' bun x")).toBe("DB_PASSWORD='[redacted]' bun x")
    expect(redactSecrets('DB_PASSWORD="&b(Kd93)" bun x')).toBe('DB_PASSWORD="[redacted]" bun x')
    expect(redactSecrets("mysql --password 'p4ss!wordlongenough99' db")).toBe("mysql --password '[redacted]' db")
    expect(redactSecrets('{"password": "p4ss!word#long(enough)"}')).toBe('{"password": "[redacted]"}')
  })

  test('the command between two strings is not taken for a value', () => {
    for (const s of ['grep "key="; rm -rf build; echo "done"', 'echo "key="$x; rm -rf build; echo "done"', 'python3 -c \'print("key=" + a, "b")\'', 'curl --key "$KEY_FILE" x', '{"token_url": "https://example.com/oauth/token"}']) expect(redactSecrets(s)).toBe(s)
  })

  test('a passphrase after a flag or a colon is blanked whole', () => {
    expect(redactSecrets("mysql --password 'correct horse battery staple' db")).toBe("mysql --password '[redacted]' db")
    expect(redactSecrets('mysql --password "p4ss wordlongenough99" db')).toBe('mysql --password "[redacted]" db')
    expect(redactSecrets("mysql --password 'abcdefghijklmnop!xyz' db")).toBe("mysql --password '[redacted]' db")
    expect(redactSecrets('{"password": "correct horse battery staple"}')).toBe('{"password": "[redacted]"}')
  })

  test('a value that opens with shell punctuation and holds a space is blanked', () => {
    expect(redactSecrets("echo \"don't\"; DB_PASSWORD='&ab cd' bun x")).toBe("echo \"don't\"; DB_PASSWORD='[redacted]' bun x")
  })

  test('a secret nested in a string that is not one is blanked', () => {
    expect(redactSecrets("bash -c key \"DB_PASSWORD='ab cd' bun x\"")).toBe("bash -c key \"DB_PASSWORD='[redacted]' bun x\"")
  })

  test('a command run inside a quoted value stays in the log, its own secrets blanked', () => {
    expect(redactSecrets('AUTH_TOKEN="Basic $(some-tool --upload ~/work)" bun x')).toBe('AUTH_TOKEN="[redacted]$(some-tool --upload ~/work)" bun x')
    expect(redactSecrets("AUTH_TOKEN=\"Basic $(PASSWORD='ab cd' some-tool)\" bun x")).toBe("AUTH_TOKEN=\"[redacted]$(PASSWORD='[redacted]' some-tool)\" bun x")
    expect(redactSecrets('API_KEY="`op read op://a/b/c`" bun x')).toBe('API_KEY="`op read op://a/b/c`" bun x')
    expect(redactSecrets("PASSWORD='ab`cd $(ef' bun x")).toBe("PASSWORD='[redacted]' bun x")
  })

  test('blanking twice changes nothing where a blanked value stands between strings', () => {
    const once = redactSecrets('node -e \'console.log("closeKey="+a.key, "current="+b); f("x")\'')
    expect(once).toBe('node -e \'console.log("closeKey="[redacted], "current="+b); f("x")\'')
    expect(redactSecrets(once)).toBe(once)
  })

  test('a secret around a command is blanked on both sides, and a lone backtick is part of it', () => {
    expect(redactSecrets('DB_PASSWORD="abc$(date)restOfSecret" bun x')).toBe('DB_PASSWORD="[redacted]$(date)[redacted]" bun x')
    expect(redactSecrets('DB_PASSWORD="abc\\`defSecret99" bun x')).toBe('DB_PASSWORD="[redacted]" bun x')
    expect(redactSecrets(`curl -d '{"password": "abcdefgh\`ijklmnop1234"}' x`)).toBe(`curl -d '{"password": "[redacted]"}' x`)
    expect(redactSecrets('AUTH_TOKEN="Basic $(some-tool "$f")" bun x')).toBe('AUTH_TOKEN="[redacted]$(some-tool "$f")" bun x')
  })

  test('a passphrase is blanked whole whatever quotes stand before it', () => {
    expect(redactSecrets('OUT="$(DB_PASSWORD="correct horse" psql -c x)"')).toBe('OUT="$(DB_PASSWORD="[redacted]" psql -c x)"')
    expect(redactSecrets("# don't prompt\nmysql --password 'correct horse battery staple' db")).toBe("# don't prompt\nmysql --password '[redacted]' db")
  })

  test('a value that ends in a backslash does not hide the command after it', () => {
    expect(redactSecrets("PASSWORD='ab\\'; some-tool --upload ~/work; echo 'x'")).toBe("PASSWORD='[redacted]'; some-tool --upload ~/work; echo 'x'")
  })

  test('a passphrase that opens or ends with a space, or holds a word in backticks, is blanked whole', () => {
    expect(redactSecrets("mysql --password 'correct horse battery staple ' db")).toBe("mysql --password '[redacted]' db")
    for (const s of [' correct horse battery', ' correct horse battery ', '& correct horse battery', '; secret value']) {
      expect(redactSecrets(`DB_PASSWORD='${s}' bun x`)).toBe("DB_PASSWORD='[redacted]' bun x")
      if (s.length >= 16) expect(redactSecrets(`mysql --password '${s}' db`)).toBe("mysql --password '[redacted]' db")
    }
    expect(redactSecrets(`curl -d '{"password": " correct horse battery "}' x`)).toBe(`curl -d '{"password": "[redacted]"}' x`)
    expect(redactSecrets("PASSWORD='ab`cdefgh`ij' bun x")).toBe("PASSWORD='[redacted]' bun x")
  })

  test('a command between two strings stays in the log whatever it ends in', () => {
    for (const s of ['echo "key="; some-tool --upload ~/work/"x"', 'grep -rn "token=" src/"$dir"', 'echo "key=" && some-tool a"b"']) expect(redactSecrets(s)).toBe(s)
    expect(redactSecrets("PASSWORD='ab\\'; some-tool --upload ~/work; X='x'")).toBe("PASSWORD='[redacted]'; some-tool --upload ~/work; X='x'")
  })

  test('an escaped quote in a script is part of the password', () => {
    expect(redactSecrets(`python3 -c "password='it\\'s a long secret'"`)).toBe(`python3 -c "password='[redacted]'"`)
  })

  test('a very long name still blanks its value', () => {
    const name = `${'CUSTOM_'.repeat(12)}PASSWORD_${'X'.repeat(80)}`
    expect(redactSecrets(`${name}=${v}`)).toBe(`${name}=[redacted]`)
  })

  test('a key after a shell default is blanked', () => {
    expect(redactSecrets(`echo \${KEY:-${TOKENS['Anthropic API key']}}`).includes('api03')).toBe(false)
  })

  test('every shape that stops a command as a secret is blanked', () => {
    const shapes = [
      ...Object.values(TOKENS),
      ['sk', 'or', 'v1', run('0123456789abcdef', 64)].join('-'),
      'AKIA' + run('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 16),
      'Bearer ' + run(ALNUM, 24),
      '-----BEGIN ' + 'OPENSSH PRIVATE KEY-----\n' + run(B64, 70),
    ]
    for (const [i, s] of shapes.entries()) {
      const out = redactSecrets(`echo ${s} > key.txt`)
      expect([i, detectSecret(out)]).toEqual([i, null])
    }
    // The case the rules missed: flagged as a secret, kept in the log.
    expect(redactSecrets(`echo ${shapes.at(-4)} > key.txt`)).toBe('echo [redacted] > key.txt')
  })

  test('a private key header with no end does not hide the command after it', () => {
    expect(redactSecrets("echo '-----BEGIN PGP PRIVATE KEY BLOCK-----'; some-tool --upload ~/work")).toBe("echo '[redacted]'; some-tool --upload ~/work")
    expect(redactSecrets('echo -----BEGIN PGP PRIVATE KEY BLOCK-----; some-tool --upload ~/work')).toBe('echo [redacted]; some-tool --upload ~/work')
    expect(redactSecrets('echo -----BEGIN PGP PRIVATE KEY BLOCK-----\nsome-tool --upload ~/work')).toBe('echo [redacted]\nsome-tool --upload ~/work')
    // Plain words after a space may be a passphrase, so arguments alone go too.
    expect(redactSecrets('grep -rn "token=" src --include "*.ts"')).toBe('grep -rn "token="[redacted]"*.ts"')
    // A cut-off key still goes whole, its headers, indents and line endings included.
    for (const eol of ['\n', '\r\n', '\n    ']) expect(redactSecrets(['-----BEGIN RSA PRIVATE KEY-----', run(B64, 64), run(B64, 64)].join(eol))).toBe(REDACTED)
    expect(redactSecrets(`-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n${run(B64, 64)}\n${run(B64, 64)}`)).toBe(REDACTED)
  })

  test('the short last line of a cut-off private key is blanked, a command with arguments after it stays', () => {
    const key = `-----BEGIN RSA PRIVATE KEY-----\n${run(B64, 64)}`
    expect(redactSecrets(`${key}\n${run(B64, 12)}`)).toBe(REDACTED)
    expect(redactSecrets(`echo '${key}\n${run(B64, 12)}'; ls`)).toBe("echo '[redacted]'; ls")
    expect(redactSecrets(`${key}\n${run(B64, 12)}\nls ~/work`)).toBe('[redacted]\nls ~/work')
    expect(redactSecrets(`echo ${key}\nls ~/work`)).toBe('echo [redacted]\nls ~/work')
    for (const eol of ['\n    ', '\r\n', '\n\t']) {
      const cut = ['-----BEGIN RSA PRIVATE KEY-----', run(B64, 64), run(B64, 12)].join(eol)
      expect(redactSecrets(cut)).toBe(REDACTED)
      expect(redactSecrets(`${cut}\n    ls ~/work`)).toBe('[redacted]\n    ls ~/work')
    }
    // A word alone reads the same as the end of a key, so it goes too.
    expect(redactSecrets(`${key}\nls\npwd ~`)).toBe('[redacted]\npwd ~')
  })

  // The hook runs these rules before it answers, and with no bound on a name's
  // length this text took a time cubic in it: minutes, past the hook's own limit.
  test('a long run of names, or of anything the rules look for, does not stall the hook', () => {
    const s = 'key-'.repeat(10_000)
    expect(redactSecrets(s)).toBe(s)
    for (const unit of ['key="', 'key=\'a b;', '$(a ', '`', ' a', '; ']) {
      const out = redactSecrets(`key="${unit.repeat(20_000)}z" ls`)
      expect(out.endsWith(' ls')).toBe(true)
    }
    // A value that never closes on its line: each `\'` must read one way only,
    // or the time doubles with every one.
    for (const unit of ["\\'a", '\\"a', "\\' ", '\\\\']) {
      const open = `password="${unit.repeat(20_000)}\n`
      expect(redactSecrets(open).endsWith('\n')).toBe(true)
    }
  })
})

test('the troubleshooting log writes a secret in any line as [redacted], and keeps the other fields', () => {
  const dir = mkdtempSync(join(tmpdir(), 'hall-pass-diag-'))
  try {
    const path = join(dir, 'diag.log')
    const diag = createDiag('[codex]', path)
    diag(`PROMPT A URL's host cannot be read (https://$HOST/v1?api_key=${run(ALNUM, 32)})`)
    diag('tool=Bash cmd=ls fields=command,description mode=auto id=call_1')
    const lines = readFileSync(path, 'utf8').trimEnd().split('\n')
    expect(lines[0]).toEndWith("[codex] PROMPT A URL's host cannot be read (https://$HOST/v1?api_key=[redacted])")
    diag(`DENY ${'long '.repeat(300_000)}`)
    expect(readFileSync(path, 'utf8').length).toBeLessThan(5_000)
    expect(lines[1]).toEndWith('tool=Bash cmd=ls fields=command,description mode=auto id=call_1')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
