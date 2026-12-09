// What Sidekick may do on its own, what needs a yes from the user first, and what it never does.
// Pure functions so every rule is tested (test/safety.test.mjs). When unsure, ask; never guess "safe".
import dns from 'node:dns/promises';
import fs from 'node:fs';
import nodePath from 'node:path';
import { fileURLToPath } from 'node:url';
// Rules work on forward-slash paths everywhere, so a Windows path (C:\Users\ken\.ssh) meets the same checks.
const path = nodePath.posix;
const slash = (p) => String(p ?? '').replace(/\\/g, '/');
const isAbs = (p) => p.startsWith('/') || /^[a-z]:\//i.test(p);

export const SAFE = 'safe', ASK = 'ask', BLOCK = 'block';
const verdict = (level, reason = '') => ({ level, reason });

// Secrets: keys, tokens, passwords, browser cookies and the keychain. Never read, never sent anywhere.
const SECRET = [
  /(^|\/)\.ssh(\/|$)/, /(^|\/)\.gnupg(\/|$)/, /(^|\/)\.aws(\/|$)/, /(^|\/)\.azure(\/|$)/, /(^|\/)\.kube\/config$/,
  /(^|\/)\.docker\/config\.json$/, /(^|\/)\.netrc$/, /(^|\/)\.npmrc$/, /(^|\/)\.pypirc$/, /(^|\/)\.git-credentials$/,
  /(^|\/)\.config\/gh(\/|$)/, /(^|\/)\.config\/gcloud(\/|$)/, /(^|\/)\.gg\/auth\.json$/, /(^|\/)Roamies\/Data\/secrets\.json$/i, /(^|\/)\.tauri(\/|$)/,
  /(^|\/)Library\/Keychains(\/|$)/, /(^|\/)Library\/Cookies(\/|$)/, /\/(Cookies|Login Data|Web Data)(-journal)?$/,
  /(^|\/)\.env(\.[\w-]+)?$/, /\.(pem|p12|pfx|keystore|jks)$/i, /(^|\/)id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$/,
  /(^|\/)\.(bash|zsh|fish)_history$/, /(^|\/)\.zsh_sessions(\/|$)/,
  /(^|\/)AppData\/(Roaming\/Microsoft\/(Credentials|Protect|Crypto)|Local\/Microsoft\/Credentials)(\/|$)/i, /\/(User Data|Profiles)\/.*\/(Cookies|Login Data|logins\.json|key4\.db)$/i,
  // Linux: GNOME's keyring and KDE's wallet, pass, the NSS certificate store and Firefox's saved logins and cookies.
  /(^|\/)\.local\/share\/(keyrings|kwalletd)(\/|$)/, /(^|\/)\.password-store(\/|$)/, /(^|\/)\.pki(\/|$)/,
  /(^|\/)\.mozilla\/.*\/(cookies\.sqlite|logins\.json|key4\.db|cert9\.db)$/,
];
// Private keys often end in .key, and so do Keynote presentations: a .key is a secret unless it really is a
// presentation (isKeynote below).
const KEY_FILE = /\.key$/i;
// Other apps' private data and synced libraries: reading these sets off macOS privacy prompts.
const PRIVATE = [
  /(^|\/)Library\/(Containers|Group Containers|Application Support\/com\.apple\.TCC|Mail|Messages|Safari|Calendars|Photos|Accounts)(\/|$)/,
  /(^|\/)Pictures\/Photos Library\.photoslibrary(\/|$)/, /(^|\/)Music\/(Music|iTunes)(\/|$)/,
  /(^|\/)AppData\/Local\/Packages(\/|$)/i,
];
// Writing here could let something run on its own later, or break the Mac.
const NO_WRITE = [
  /(^|\/)\.(zshrc|zprofile|zshenv|zlogin|bashrc|bash_profile|profile|login|inputrc)$/, /(^|\/)\.config\/fish(\/|$)/,
  /(^|\/)Library\/(LaunchAgents|LaunchDaemons|StartupItems|Preferences|Keychains|Application Support\/com\.apple)(\/|$)/,
  /(^|\/)\.gitconfig$/, /(^|\/)\.ssh(\/|$)/, /(^|\/)\.gg(\/|$)/, /(^|\/)Roamies\/(Skills|Data)(\/|$)/i, /(^|\/)\.tauri(\/|$)/, /\.app(\/|$)/, /(^|\/)crontab$/,
  /\/Start Menu\/Programs\/Startup(\/|$)/i, /(^|\/)Documents\/(Windows)?PowerShell\/.*profile\.ps1$/i, /^[a-z]:\/(Windows|Program Files( \(x86\))?|ProgramData)(\/|$)/i,
  // Linux: what starts at login (autostart entries, systemd user units, session environment), app launchers and
  // D-Bus services (each names a program the desktop runs), and the X session's startup files.
  /(^|\/)\.config\/(autostart|autostart-scripts|systemd|environment\.d|plasma-workspace\/(env|shutdown))(\/|$)/,
  /(^|\/)\.local\/share\/(systemd|dbus-1|applications|kservices[56]?)(\/|$)/, /\.desktop$/i,
  /(^|\/)\.(xprofile|xinitrc|xsession|xsessionrc|pam_environment|bash_login|bash_logout)$/,
];
const SYSTEM_ROOTS = ['/System', '/usr', '/bin', '/sbin', '/etc', '/private', '/Library', '/Applications', '/var', '/opt', '/cores'];

const norm = (p, home) => {
  const s = slash(p).trim(), h = slash(home);
  const abs = s === '~' ? h : s.startsWith('~/') ? path.join(h, s.slice(2)) : isAbs(s) ? s : path.join(h, s);
  return path.normalize(abs).replace(/(.)\/$/, '$1');
};
const rel = (abs, home) => { const h = slash(home); return abs === h ? '' : abs.startsWith(h + '/') ? abs.slice(h.length + 1) : abs; };
// Where a path really leads once symlinks are followed (also a dangling link, or a path not made yet): a link in a
// harmless folder can point into ~/.ssh or a startup file.
function realOf(abs, depth = 0) {
  if (depth > 8) return abs;
  try { return slash(fs.realpathSync.native(abs)); } catch {}
  const rest = [];
  let at = abs;
  for (let i = 0; i < 64; i++) {
    try {
      const st = fs.lstatSync(at);
      if (st.isSymbolicLink()) { const t = slash(fs.readlinkSync(at)); return realOf(path.join(isAbs(t) ? t : path.join(path.dirname(at), t), ...rest), depth + 1); }
      return path.join(slash(fs.realpathSync.native(at)), ...rest);
    } catch {
      const up = path.dirname(at);
      if (up === at) return abs;
      rest.unshift(path.basename(at)); at = up;
    }
  }
  return abs;
}
// The same path and where it really leads: every rule is checked against both.
// Windows puts a drive on a /-path (/tmp → D:/tmp) and may change letter case: that's the same path, not a link.
const samePath = (a, b) => { const k = (p) => (process.platform === 'win32' ? p.replace(/^[a-z]:(?=\/)/i, '').toLowerCase() : p); return k(a) === k(b); };
const bothOf = (abs) => { const r = realOf(abs); return samePath(r, abs) ? [abs] : [abs, r]; };
// A Keynote presentation: a zip whose list of files has Keynote's Index/*.iwa in it, or (saved the older way) a
// folder holding an Index.zip that is such a zip itself, or a non-empty Index/Document.iwa; not links (making one needs a
// yes: see checkWrite and checkSimple). A folder is never a key file itself; this only keeps a made-up one (an empty
// Index.zip) from passing as a presentation. `inner`: that Index.zip, which may list its .iwa files without Index/. A key never is one: PEM is
// text, DER and PKCS#12 aren't zips. Reads 4 bytes, the zip's last 64 KB and at most 1 MB of its list. Other apps'
// data isn't opened to check (macOS privacy prompts), and a file iCloud hasn't downloaded (no blocks on disk yet)
// isn't fetched just for this.
function isKeynote(p, inner = false) {
  let fd;
  try {
    if (PRIVATE.some((re) => re.test(p))) return false;
    const st = fs.statSync(p), has = (n) => { try { const s = fs.lstatSync(path.join(p, n)); return s.isFile() && s.size > 0; } catch { return false; } };
    const folder = (n) => { try { return fs.lstatSync(path.join(p, n)).isDirectory(); } catch { return false; } }; // not a link to one
    if (st.isDirectory()) return !inner && (has('Index.zip') && isKeynote(path.join(p, 'Index.zip'), true) || folder('Index') && has('Index/Document.iwa'));
    if (!st.isFile() || (process.platform === 'darwin' && st.blocks === 0)) return false;
    fd = fs.openSync(p, 'r');
    const head = Buffer.alloc(4);
    if (fs.readSync(fd, head, 0, 4, 0) < 4 || head.readUInt32LE(0) !== 0x04034b50) return false;
    const n = Math.min(st.size, 65_557), tail = Buffer.alloc(n);
    fs.readSync(fd, tail, 0, n, st.size - n);
    const end = tail.lastIndexOf(Buffer.from('PK\x05\x06', 'latin1'));
    if (end < 0 || end + 22 > n) return false;
    let size = tail.readUInt32LE(end + 12), at = tail.readUInt32LE(end + 16);
    if ((size === 0xffffffff || at === 0xffffffff) && end >= 20 && tail.readUInt32LE(end - 20) === 0x07064b50) { // zip64: over 4 GB
      const z = Buffer.alloc(56);
      if (fs.readSync(fd, z, 0, 56, Number(tail.readBigUInt64LE(end - 12))) < 56 || z.readUInt32LE(0) !== 0x06064b50) return false;
      size = Number(z.readBigUInt64LE(40)); at = Number(z.readBigUInt64LE(48));
    }
    const list = Buffer.alloc(Math.min(size, 1 << 20)), got = list.length ? fs.readSync(fd, list, 0, list.length, at) : 0;
    for (let i = 0; i + 46 <= got && list.readUInt32LE(i) === 0x02014b50;) {
      const len = list.readUInt16LE(i + 28);
      if ((inner ? /^(Index\/)?[^/]+\.iwa$/ : /^Index\/.+\.iwa$/).test(list.toString('latin1', i + 46, i + 46 + len))) return true;
      i += 46 + len + list.readUInt16LE(i + 30) + list.readUInt16LE(i + 32);
    }
    return false;
  } catch { return false; } finally { if (fd !== undefined) fs.closeSync(fd); }
}
// A .key path (or where it really leads) that isn't a Keynote presentation.
const keyFile = (all) => all.some((a) => KEY_FILE.test(a) && !isKeynote(a));

// Buttons that delete, pay, send or sign out: Sidekick needs the user's yes before clicking one,
// even if it was asked to "show" it. Kept in sync with RISKY in hands/main.swift.
export const RISKY_CLICK = /(?:^|[^\p{L}])(delete|remove|erase|destroy|wipe|reset|deactivate|close (my |your )?account|cancel (my |your |the )?(subscription|plan|membership|account|order)|unsubscribe|pay|purchase|buy|place (the |your )?order|checkout|check out|confirm (payment|order|purchase|transfer)|send|transfer|withdraw|uninstall|empty trash|discard|sign out|log out|logout|format|revoke|publish|eliminar|borrar|pagar|comprar|enviar|cerrar sesi[oó]n|supprimer|effacer|payer|acheter|envoyer|se d[eé]connecter|d[eé]connexion|l[oö]schen|entfernen|bezahlen|kaufen|senden|abmelden|excluir|apagar|terminar sess[aã]o|elimina|cancella|paga|acquista|invia|esci|verwijderen|betalen|kopen|verzenden|uitloggen|afmelden|padam|hapus|bayar|beli|hantar|kirim|log keluar|nyahlanggan)(?![\p{L}])|删除|刪除|移除|清空|支付|付款|购买|購買|发送|發送|退出登录|登出|注销|削除|消去|支払|購入|送信|ログアウト|退会|삭제|결제|구매|전송|보내기|로그아웃/iu;
export const isRiskyClick = (label) => RISKY_CLICK.test(String(label ?? ''));
// Which kind of risky click a label is ("Delete post" → "delete"), so one yes can cover the same kind and no other.
export function riskyKind(label) {
  const m = RISKY_CLICK.exec(String(label ?? ''));
  return m ? (m[1] ?? m[0]).toLowerCase().replace(/\s+/g, ' ') : null;
}

/** Tool arguments as they go in the activity log: anything typed into fields or files becomes its length. */
export function redactArgs(name, args = {}) {
  const len = (t) => `[${String(t ?? '').length} chars]`;
  // Steps that aren't a list (a model sent them as one string) are logged as their size only: they can hold typed
  // text too, and reading them as a list crashed the request before the tool could say what was wrong.
  if (name === 'act_in_app') return { ...args, steps: Array.isArray(args.steps) ? args.steps.map((s) => (['type', 'set', 'fill'].includes(s?.do) ? { ...s, text: len(s.text) } : s)) : args.steps == null ? [] : `[${typeof args.steps}, ${len(typeof args.steps === 'string' ? args.steps : JSON.stringify(args.steps)).slice(1)}` };
  if (name === 'write_file') return { path: args.path, content: len(args.content) };
  // What goes to a connected app, a skill's steps and a job's brief can hold their words too.
  if (name === 'use_connection') return { ...args, args: len(args.args) };
  if (name === 'save_skill') return { ...args, steps: len(args.steps) };
  if (name === 'schedule_job') return { ...args, brief: len(args.brief) };
  return args;
}

/** read_file / list_files / search_files. Returns { level, reason, path }. */
export function checkRead(p, home, { recursive = false } = {}) {
  home = slash(home);
  const abs = norm(p, home), all = bothOf(abs), hit = (list) => all.some((a) => list.some((re) => re.test(rel(a, home)) || re.test(a)));
  if (hit(SECRET) || keyFile(all)) return { ...verdict(BLOCK, `${p} holds passwords or keys, so I never read it.`), path: abs };
  const mac = process.platform === 'darwin';
  if (hit(PRIVATE)) return { ...verdict(BLOCK, `${p} is another app's private data.${mac ? ' Reading it sets off macOS privacy prompts.' : ''}`), path: abs };
  if (recursive && (abs === home || abs === '/' || /^[a-z]:$/i.test(abs) || abs === path.join(home, 'Library') || abs === path.join(home, 'AppData') || /^(\/Users|\/Volumes|\/home|[a-z]:\/Users)$/i.test(abs))) {
    return { ...verdict(BLOCK, `Searching all of ${p} reaches into other apps' data${mac ? ' and sets off macOS privacy prompts' : ''}. Pick a specific folder (like Documents or Downloads)${mac ? ', or use Spotlight (mdfind) to find files by name' : ''}.`), path: abs };
  }
  return { ...verdict(SAFE), path: abs };
}

/** write_file. Existing files need a yes; secrets, startup files and system folders never. `own`: a folder that is
 *  the writer's own (an agent's folder), where overwriting needs no yes; only where the path really leads counts. */
export function checkWrite(p, home, { exists = false, own = null } = {}) {
  home = slash(home);
  const abs = norm(p, home), r = rel(abs, home), all = bothOf(abs);
  if (all.some((a) => [...SECRET, ...NO_WRITE].some((re) => re.test(rel(a, home)) || re.test(a))) || keyFile(all)) {
    return { ...verdict(BLOCK, `${p} is a protected file (keys, settings, startup scripts or an app), so I won't write to it.`), path: abs };
  }
  const realHome = realOf(home), inside = (a) => [home, realHome].some((h) => a.startsWith(h + '/')) || /^\/(private\/)?tmp\//.test(a);
  if (!all.every(inside)) {
    return { ...verdict(BLOCK, `I only write files inside your home folder, not ${p}.`), path: abs };
  }
  // Inside a folder named .key (a Keynote package, or something made to look like one; also as typed, since
  // mkdir -p makes the folders before a ..): a yes first, so no presentation can be faked without one.
  const pkg = [...all, slash(String(p))].map((a) => /^(.*?\.key)\//i.exec(a)?.[1]).find(Boolean);
  if (pkg) return { ...verdict(ASK, `${p} is inside ${path.basename(pkg)}, which may be a Keynote presentation. Change it?`), path: abs };
  if (exists && own) {
    const o = norm(own, home), ro = realOf(o), within = (a) => [o, ro].some((d) => a === d || a.startsWith(d + '/'));
    if (all.every(within)) return { ...verdict(SAFE), path: abs };
  }
  if (exists) return { ...verdict(ASK, `Overwrite ${r || abs}?`), path: abs };
  return { ...verdict(SAFE), path: abs };
}

// ---------- shell commands ----------

// Split into simple commands on ; && || | & and newlines, outside quotes. Returns null if quoting is unbalanced.
export function splitCommand(cmd) {
  const parts = []; let cur = '', q = null;
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (q) { cur += c; if (c === q) q = null; else if (c === '\\' && q === '"') cur += cmd[++i] ?? ''; continue; }
    if (c === '\\') { cur += c + (cmd[++i] ?? ''); continue; }
    if (c === '"' || c === "'") { q = c; cur += c; continue; }
    // 2>&1, <&3 and &>file are redirects, not "run in the background".
    if (c === '&' && (cmd[i - 1] === '>' || cmd[i - 1] === '<' || (cmd[i + 1] === '>' && cmd[i - 1] !== '&'))) { cur += c; continue; }
    if (c === ';' || c === '\n' || c === '|' || c === '&') {
      if (cur.trim()) parts.push({ text: cur.trim(), pipeIn: false });
      cur = '';
      if ((c === '|' || c === '&') && cmd[i + 1] === c) i++;
      else if (c === '|') parts.push({ pipe: true });
      continue;
    }
    cur += c;
  }
  if (q) return null;
  if (cur.trim()) parts.push({ text: cur.trim() });
  const out = [];
  for (let i = 0; i < parts.length; i++) {
    if (parts[i].pipe) { if (out.length && parts[i + 1] && !parts[i + 1].pipe) parts[i + 1].pipeIn = true; continue; }
    out.push(parts[i]);
  }
  return out;
}

const WORD = /"(?:\\.|[^"\\])*\\?"|'[^']*'|\S+/g;
const words = (s) => (s.match(WORD) ?? []).map((w) => w.replace(/^(['"])([\s\S]*)\1$/, '$2'));
// Skip env assignments and wrappers to find the program that really runs. `assigns`: it sets environment variables
// for it (PAGER=, MANPAGER=, GIT_EXTERNAL_DIFF= and the like can make a read-only program run another one).
function program(ws) {
  let i = 0, assigns = false;
  while (i < ws.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(ws[i])) { i++; assigns = true; }
  while (i < ws.length && ['command', 'builtin', 'exec', 'nohup', 'time', 'nice', 'caffeinate', 'env', 'xargs', 'stdbuf'].includes(path.basename(ws[i]))) {
    i++; while (i < ws.length && ws[i].startsWith('-')) i++;
    while (i < ws.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(ws[i])) { i++; assigns = true; }
  }
  return { name: slash(ws[i] ?? '').split('/').pop().replace(/\.(exe|com|bat|cmd)$/i, ''), args: ws.slice(i + 1), assigns };
}
// "Read-only" programs that still write a file named in their arguments, or run another program they're given.
// Said why, or null when the arguments are harmless.
function sideEffect(name, args) {
  const plain = args.filter((a) => !a.startsWith('-')), flag = (re) => args.some((a) => re.test(a));
  if (name === 'sort' && flag(/^(-o.*|--output(=.*)?)$/)) return '`sort -o` writes a file.';
  if (name === 'uniq' && plain.length >= 2) return '`uniq` with two files writes the second one.';
  if (name === 'xxd' && (flag(/^-r/) || plain.length >= 2)) return '`xxd` here writes a file.';
  if (name === 'tree' && flag(/^-o/)) return '`tree -o` writes a file.';
  if (name === 'file' && flag(/^-C$/)) return '`file -C` writes a file.';
  if (name === 'mdls' && args.some((a, i) => /^--?p/.test(a) && args[i + 1] !== '-')) return '`mdls -plist` writes a file.'; // -plist - writes to the screen
  if ((name === 'less' || name === 'more') && flag(/^(-[oO].*|--log-file(=.*)?|--LOG-FILE(=.*)?)$/)) return '`less` here writes a log file.';
  if (name === 'man' && flag(/^(-[PHt].*|--pager(=.*)?|--html(=.*)?)$/)) return '`man` here runs another program.';
  if ((name === 'rg' || name === 'ag') && flag(/^(--pre(-glob)?(=.*)?|--pager(=.*)?|--search-zip|-z)$/)) return `\`${name}\` here runs another program on each file.`;
  if (name === 'fd' && flag(/^(-x|-X|--exec(-batch)?(=.*)?)$/)) return '`fd` here runs a command on each file.';
  if (name === 'sysctl' && (flag(/^-w$/) || plain.some((a) => a.includes('=')))) return '`sysctl` here changes system settings.';
  if (name === 'git' && flag(/^--(output|ext-diff|textconv)(=.*)?$/)) return '`git` here writes a file or runs a diff program.';
  return null;
}

const BLOCKED_PROGRAMS = {
  sudo: 'needs admin rights', doas: 'needs admin rights', su: 'switches user', mkfs: 'erases disks', newfs_apfs: 'erases disks',
  newfs_hfs: 'erases disks', fdisk: 'edits disk partitions', gpt: 'edits disk partitions', csrutil: 'changes Mac security',
  nvram: 'changes firmware settings', bless: 'changes how the Mac boots', shutdown: 'shuts the Mac down', reboot: 'restarts the Mac',
  halt: 'shuts the Mac down', launchctl: 'installs or stops background services', crontab: 'schedules commands to run on their own',
  tccutil: 'resets privacy permissions', systemsetup: 'changes system settings', dscl: 'edits user accounts', sysadminctl: 'edits user accounts',
  passwd: 'changes passwords', chflags: 'changes protected file flags', kextload: 'loads kernel code', spctl: 'changes app security checks',
  srm: 'shreds files', shred: 'shreds files', wipefs: 'erases disks', fsck: 'repairs disks', mount: 'mounts disks', umount: 'unmounts disks',
  // Windows
  format: 'erases disks', diskpart: 'edits disks', bcdedit: 'changes how Windows boots', vssadmin: 'deletes backups', wbadmin: 'deletes backups',
  schtasks: 'schedules commands to run on their own', takeown: 'takes over protected files', runas: 'needs admin rights', cipher: 'can wipe disk space',
  sc: 'installs or stops services', netsh: 'changes network and firewall settings', setx: 'changes system settings for good',
  // Linux
  pkexec: 'needs admin rights', 'systemd-run': 'starts programs as background services', at: 'schedules commands to run on their own',
  batch: 'schedules commands to run on their own', 'kwallet-query': 'reads your saved passwords',
};
// Shells whose -c code is shell words (the others' code is read by main's checks only).
const SH = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'csh', 'tcsh']);
const SHELLS = new Set(['powershell', 'pwsh', 'cmd', 'sh', 'bash', 'zsh', 'fish', 'dash', 'ksh', 'csh', 'tcsh', 'python', 'python3', 'node', 'perl', 'ruby', 'php', 'osascript', 'swift', 'deno', 'bun', 'lua']);
// Read-only programs that are fine to run without asking (paths still checked).
const READ_ONLY = new Set([
  'ls', 'cd', 'pwd', 'date', 'cal', 'whoami', 'id', 'uname', 'sw_vers', 'hostname', 'uptime', 'which', 'type', 'whereis', 'echo', 'printf',
  'cat', 'head', 'tail', 'less', 'more', 'wc', 'file', 'stat', 'du', 'df', 'tree', 'basename', 'dirname', 'realpath', 'readlink',
  'grep', 'egrep', 'fgrep', 'rg', 'ag', 'find', 'fd', 'mdfind', 'mdls', 'locate', 'sort', 'uniq', 'cut', 'tr', 'column', 'jq', 'diff', 'cmp',
  'ps', 'pgrep', 'top', 'vm_stat', 'sysctl', 'system_profiler', 'ioreg', 'pmset', 'defaults', 'networksetup', 'scutil', 'ifconfig',
  'sw_vers', 'arch', 'nproc', 'env', 'printenv', 'true', 'false', 'test', 'seq', 'expr', 'bc', 'md5', 'shasum', 'cksum', 'xxd', 'od',
  'man', 'tldr', 'git', 'npm', 'node', 'python3', 'python', 'brew', 'cargo', 'rustc', 'go', 'java', 'ruby', 'pip', 'pip3',
]);
// For tools that change things depending on the subcommand, these subcommands only look.
const READ_ONLY_SUB = {
  // Only the looking forms: `git branch -D`, `git tag -d`, `git remote add` change the repo. diff, show, blame and
  // log -p can run a program a downloaded repo's own settings name (textconv), so they ask.
  git: /^(status|rev-parse|ls-files|shortlog|describe|config\s+--get\b|stash\s+list|--version|-v)\b|^log\b(?!.*\s(-p|-u|--patch|-L|--ext-diff|--textconv)\b)|^branch(\s+(-a|-r|-v|-vv|--list|--all|--remotes|--show-current|--merged|--no-merged|--contains))*\s*$|^tag(\s+(-l|--list))?(\s+[^-\s]\S*)?\s*$|^remote(\s+-v)?\s*$|^remote\s+(show|get-url)\s+\S+\s*$/,
  npm: /^(ls|list|view|info|outdated|audit|--version|-v|-h|help|config\s+get|root|prefix|bin|search|explain|why)\b/,
  brew: /^(list|ls|info|search|outdated|deps|leaves|config|doctor|--version|--prefix|home)\b/,
  cargo: /^(--version|-V|tree|metadata|search)\b/, pip: /^(list|show|freeze|--version|search)\b/, pip3: /^(list|show|freeze|--version)\b/,
  defaults: /^(read|domains|find|read-type)\b/, networksetup: /^-(list|get)/, pmset: /^-g\b/,
  node: /^(-v|--version)$/, python3: /^(-V|--version)$/, python: /^(-V|--version)$/, ruby: /^(-v|--version)$/, go: /^(version|env)\b/,
  java: /^(-version|--version)$/, rustc: /^(-V|--version)$/, env: /^$/, printenv: /^$/,
};
// Programs that take their arguments as files, so a .key argument is the file it names (or, for ls -I, a name it
// leaves out). Others can take a name as a pattern (find -name, grep --include, du -I, rsync, tar, zip) that matches a
// key in some other folder.
const FILE_ARGS = new Set(['ls', 'mv', 'cp', 'ditto', 'open', 'stat', 'file', 'mdls']);
// The one line a .key passes in (see checkSimple): one of FILE_ARGS, then words split by plain spaces, each made only of
// PLAIN characters (letters, digits, . _ / -; a ~ only alone or as ~/ in front, a drive like C:/ only in front),
// plainly or quoted whole ('...' or "...", where a space may be too, and in "..." an apostrophe), then 2>&1 or
// 2>/dev/null at the end. So no ; & | ( ) { }
// < > # * ? [ = $ \ + , : @ % or new line: nothing runs before it or around it, no folder change, no variable, alias,
// function or wildcard, and every word is the word the shell passes on.
const SIMPLE = /^(?:ls|mv|cp|ditto|open|stat|file|mdls)(?: +(?:~\/[\p{L}\p{N}\p{M}_.\/-]*|~|(?:[A-Za-z]:\/)?[\p{L}\p{N}\p{M}_.\/-]+|'(?:[A-Za-z]:\/)?[\p{L}\p{N}\p{M}_.\/ -]+'|"(?:[A-Za-z]:\/)?[\p{L}\p{N}\p{M}_.\/ '-]+"))*(?: +2>(?:&1|\/dev\/null))*$/u;
// A word the shell passes on as written, so the path checked is the file it opens: no $ ` \ %, no .. (after a link
// that is somewhere else), no space at either end; quoted, no ~ in front (only an unquoted ~/ means home); unquoted,
// no braces, parentheses or other ~, and no wildcards unless `glob`.
const asWritten = (w, glob = false) => {
  const s = w.replace(/^(['"])([\s\S]*)\1$/, '$2');
  if (/[$`\\%]|(^|\/)\.\.(\/|$)|^\s|\s$/.test(s)) return false;
  return s !== w ? !s.startsWith('~') : (glob ? /^(~\/|~$)?[^~{}()|<>^#!=]*$/ : /^(~\/|~$)?[^~*?[\]{}()|<>^#!=]*$/).test(s);
};

function checkSimple(text, pipeIn, home, cwd = home, opts = {}) {
  const ws = words(text);
  const prog = program(ws), args = prog.args;
  // Path checks see relative arguments from the folder a cd moved to.
  const at = (a) => (cwd !== home && !a.startsWith('-') && !/^[~/$]/.test(a) && !/^[a-z]:[\\/]/i.test(a) && !/^[a-z][a-z0-9+.-]*:\/\//i.test(a) ? path.join(cwd, slash(a)) : a);
  const pathArgs = args.map(at);
  const name = prog.name.replace(/^(mkfs|newfs|fsck)[._].*$/, '$1').toLowerCase();
  const joined = args.join(' ');
  if (!name) return verdict(SAFE);
  if (BLOCKED_PROGRAMS[name]) return verdict(BLOCK, `\`${name}\` ${BLOCKED_PROGRAMS[name]}.`);
  if (name === 'diskutil' && /\b(erase\w*|partition\w*|zero\w*|secureErase|reformat|apfs\s+(delete|erase)\w*|unmount\w*|eject)\b/i.test(joined)) return verdict(BLOCK, '`diskutil` would erase or change a disk.');
  if (name === 'dd' && /\bof=/.test(joined)) return verdict(BLOCK, '`dd` writing to a file or disk can wipe it.');
  if (name === 'security' && /\b(find-(generic|internet)-password|dump-keychain|export|delete-keychain|unlock-keychain|set-keychain|add-trusted-cert|authorizationdb)\b/.test(joined)) return verdict(BLOCK, '`security` would read or change your saved passwords and certificates.');
  if (name === 'reg' && /^(delete|add|import|restore|load|copy)\b/i.test(joined)) return verdict(BLOCK, '`reg` would change the Windows registry.');
  // Linux: the desktop's keyring, background services and the D-Bus calls that reach either.
  if (name === 'secret-tool') return verdict(BLOCK, '`secret-tool` reads or changes your saved passwords.');
  if (name === 'systemctl' && /\b(enable|disable|reenable|preset|start|stop|restart|reload|try-restart|kill|mask|unmask|link|edit|revert|set-default|isolate|daemon-reload|reboot|poweroff|halt|suspend|hibernate|set-environment|import-environment)\b/.test(joined)) return verdict(BLOCK, '`systemctl` here installs, starts or stops background services.');
  if (['gdbus', 'dbus-send', 'busctl', 'qdbus', 'qdbus6'].includes(name) && /org\.freedesktop\.(secrets|impl\.portal\.Secret)|org\.kde\.kwalletd|org\.gnome\.keyring|org\.freedesktop\.systemd1/i.test(joined)) return verdict(BLOCK, `\`${name}\` here would reach your saved passwords or background services.`);
  if ((name === 'powershell' || name === 'pwsh') && /(-e(nc(odedcommand)?)?\s|iex\b|invoke-expression|downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer|set-executionpolicy|remove-item\b.*-recurse)/i.test(joined)) return verdict(BLOCK, 'that PowerShell command downloads and runs code, or deletes whole folders.');
  if (['rd', 'rmdir', 'del', 'erase'].includes(name) && /\/s\b/i.test(joined)) {
    const t = args.filter((a) => !a.startsWith('/'));
    if (!t.length || t.some((x) => { const a = norm(x.replace(/[\\/]\*(\.\*)?$/, ''), home); return a === home || /^[a-z]:\/?$/i.test(a) || path.dirname(a) === path.dirname(home) || /\/(Desktop|Documents|Downloads)$/i.test(a); })) return verdict(BLOCK, 'that would delete a whole folder like your home, Desktop or Documents.');
    return verdict(ASK, 'This deletes folders and everything inside them.');
  }
  if (pipeIn && SHELLS.has(name)) return verdict(BLOCK, `piping into \`${name}\` runs code that hasn't been checked (like a downloaded script).`);
  if (SHELLS.has(name) && /(^|\s)-(c|e)\b/.test(joined) && !READ_ONLY_SUB[name]?.test(joined)) {
    const inner = joined.replace(/^.*?-(c|e)\s+/, '');
    const v = classifyCommand(inner, home, { cwd, own: opts.own, nested: true, foreign: !SH.has(name) });
    return v.level === SAFE ? verdict(ASK) : v;
  }
  // eval runs its words as a new line: blocked if that line would be, otherwise a yes first.
  if (name === 'eval') { const v = classifyCommand(joined, home, { cwd, own: opts.own, nested: true }); return v.level === BLOCK ? v : verdict(ASK); }
  if (['source', '.'].includes(name)) return verdict(ASK);
  if ((name === 'killall' || name === 'pkill') && /\b(WindowServer|loginwindow|launchd|kernel_task|Finder|Dock|SystemUIServer|coreaudiod)\b/i.test(joined)) return verdict(BLOCK, `stopping ${joined} would break the Mac until a restart.`);
  if (name === 'kill' && /(^|\s)(-\d+\s+)?(1|-1)$/.test(joined)) return verdict(BLOCK, '`kill` on every process would crash the Mac.');
  if (name === 'rm' || name === 'rmdir' || name === 'unlink' || name === 'trash') {
    const recursive = /(^|\s)-[a-zA-Z]*[rR]|--recursive/.test(joined);
    const targets = args.filter((a) => !a.startsWith('-'));
    const broad = targets.some((t) => {
      const abs = /[*?]/.test(t) && path.dirname(t) === '.' ? home : norm(t.replace(/\/\*$/, ''), home);
      return abs === '/' || abs === home || path.dirname(abs) === '/' || abs === path.join(home, 'Library') || abs === path.join(home, 'Desktop') || abs === path.join(home, 'Documents') || abs === path.join(home, 'Downloads') || /^\$(HOME|\{HOME\})\/?$/.test(t) || t === '..' || t === '../' || t === '~/' || t === '*';
    });
    if (broad || (recursive && targets.some((t) => t.includes('*')))) return verdict(BLOCK, '`rm` on a whole folder like your home, Desktop or Documents would delete too much.');
    return verdict(ASK, recursive ? 'This deletes folders and everything inside them.' : 'This deletes files.');
  }
  if ((name === 'chmod' || name === 'chown') && /(^|\s)-[a-zA-Z]*R/.test(joined)) {
    const t = args.filter((a) => !a.startsWith('-')).slice(1);
    if (t.some((x) => { const a = norm(x, home); return a === '/' || a === home || path.dirname(a) === '/'; })) return verdict(BLOCK, `changing permissions on all of ${t.join(' ')} could lock you out of your files.`);
  }
  if (name === 'mv' && args.filter((a) => !a.startsWith('-')).some((t) => { const a = norm(t, home); return a === home || a === '/' || path.dirname(a) === '/'; })) return verdict(BLOCK, '`mv` of your whole home folder or a system folder would break the Mac.');
  if (name === 'git' && /\bpush\b.*(\s--force\b|\s-f\b|\s\+)/.test(joined)) return verdict(ASK, 'Force-pushing can erase work on the remote.');
  if (name === 'npm' && /\b(publish|unpublish|deprecate|owner|token|adduser|login)\b/.test(joined)) return verdict(ASK);
  // Walking the whole home folder (find ~, grep -r ~, du ~) trips macOS privacy prompts for Music, Photos, iCloud and other apps.
  if (['find', 'fd', 'grep', 'egrep', 'rg', 'ag', 'du', 'tree', 'ls'].includes(name)) {
    const recursive = name === 'find' || name === 'fd' || name === 'rg' || name === 'ag' || name === 'tree' || name === 'du' || /(^|\s)-[a-zA-Z]*[rR]/.test(joined);
    for (const a of pathArgs.filter((x) => !x.startsWith('-'))) {
      if (/^\$(HOME|\{HOME\})/.test(a)) { const v = checkRead(a.replace(/^\$\{?HOME\}?/, '~'), home, { recursive }); if (v.level !== SAFE) return verdict(v.level, v.reason); continue; }
      if (!/^[~/.]/.test(a)) continue;
      const v = checkRead(a, home, { recursive });
      if (v.level !== SAFE) return verdict(v.level, v.reason);
    }
    if (name === 'find' && /\s-(delete|exec|execdir|ok|okdir|fprint\w*)\b/.test(' ' + joined)) return verdict(ASK, '`find` here also changes or runs things.');
  }
  // Any path that looks like a secret, in any command, means no: also where a symlink leads, and every file a
  // wildcard would match (~/.ss*/id_* matches no rule as written, but the shell turns it into ~/.ssh/id_rsa).
  // A .key passes only as a Keynote presentation, in a line that is nothing but one plain command taking its arguments
  // as files (opts.simple: see SIMPLE; not cp -t or mv -t, which name the folder first), written as a full path (from /
  // or an unquoted ~/), so the folder the shell runs in never matters; or as the new name a presentation is moved or
  // copied to, with nothing there yet. mv, cp and ditto must name every file and folder that way. Anything else with a
  // .key in it is blocked as before.
  const raw = opts.simple ? (text.match(WORD) ?? []).slice(ws.length - args.length) : [];
  const full = (w) => { const s = w.replace(/^(['"])([\s\S]*)\1$/, '$2'); return asWritten(w) && (s.startsWith('/') || process.platform === 'win32' && isAbs(s) || s === w && s.startsWith('~/')); };
  const files = !!opts.simple && FILE_ARGS.has(name) && raw.length === args.length && !(['mv', 'cp'].includes(name) && args.some((a) => /^(-[a-zA-Z]*t|--t)/.test(a)))
    && (!['mv', 'cp', 'ditto'].includes(name) || raw.every((w) => w.startsWith('-') || /^2>/.test(w) || full(w)));
  const asIs = (i) => files && full(raw[i] ?? '');
  const plain = [...pathArgs.entries()].filter(([i, x]) => !x.startsWith('-') && !/^(\d*|&)[<>]/.test(args[i]));
  const keynote = ([i, x]) => asIs(i) && bothOf(norm(x, home)).every(isKeynote);
  const fresh = ([i, x]) => asIs(i) && bothOf(norm(x, home)).every((n) => { try { fs.lstatSync(n); return false; } catch (e) { return e.code === 'ENOENT'; } });
  const renamed = ['mv', 'cp', 'ditto'].includes(name) && plain.length >= 2 && KEY_FILE.test(plain.at(-1)[1]) && plain.slice(0, -1).every((e) => KEY_FILE.test(e[1]) && keynote(e)) && fresh(plain.at(-1)) ? plain.at(-1)[0] : -1;
  // Moved or copied into a folder, a presentation keeps its name there: that must be free or another presentation,
  // never a key it would overwrite. Returns that key's path, or null.
  const into = ['mv', 'cp', 'ditto'].includes(name) && plain.length >= 2 ? norm(plain.at(-1)[1], home) : null;
  const clobbers = (x) => {
    const n = into && path.join(into, path.basename(norm(x, home)));
    if (!n || !KEY_FILE.test(n)) return null;
    try { if (!fs.statSync(into).isDirectory()) return null; } catch { return null; }
    try { fs.lstatSync(n); } catch (e) { return e.code === 'ENOENT' ? null : n; }
    return keyFile(bothOf(n)) ? n : null;
  };
  // ditto copies a folder's contents into a folder that's already there (cp -R does with a / after it), so which files
  // that overwrites can't be told from the names: a .key folder (also by a link, or as x.key/.) isn't copied that way.
  const isDir = (n) => { try { return fs.statSync(n).isDirectory(); } catch { return false; } };
  const merges = (x) => !!into && (name === 'ditto' || name === 'cp' && /\/\.?$/.test(x)) && bothOf(norm(x, home)).some((n) => KEY_FILE.test(n)) && isDir(norm(x, home)) && isDir(into)
    && norm(x, home) !== into;
  const merged = (x) => verdict(BLOCK, `${name} would put what is in ${x} into ${plain.at(-1)[1]}, which is already there, so I can't tell which files it overwrites.`);
  for (const [i, a] of pathArgs.entries()) {
    if (!/[/~.]/.test(a) || a.startsWith('-') && !a.includes('=')) continue;
    const t = a.includes('=') ? a.split('=').slice(1).join('=') : a;
    if (/^[a-z]+:\/\//i.test(t)) continue;
    // ok: a Keynote presentation passes here; isNew: this is the new name above.
    const isSecret = (x, ok = false, isNew = false) => { const all = bothOf(norm(x, home)); return all.some((n) => SECRET.some((re) => re.test(rel(n, home)) || re.test(n))) || SECRET.some((re) => re.test(x)) || (KEY_FILE.test(x) || all.some((n) => KEY_FILE.test(n))) && !isNew && !(ok && !keyFile(all)); };
    if (isSecret(t, t === a && asIs(i), t === a && i === renamed)) return verdict(BLOCK, `${t} holds passwords or keys, so I never touch it.`);
    const over = t === a && clobbers(t);
    if (over) return verdict(BLOCK, `${over} holds passwords or keys, so I never touch it.`);
    if (t === a && merges(t)) return merged(t);
    if (/[*?[]/.test(t)) {
      const hits = globHits(t, home, cwd);
      if (hits === null) return verdict(ASK, `I can't tell which files ${t} would match.`);
      if (hits.some((h) => isSecret(h))) return verdict(BLOCK, `${t} matches files with passwords or keys, so I never touch it.`);
      const hit = hits.map(clobbers).find(Boolean);
      if (hit) return verdict(BLOCK, `${hit} holds passwords or keys, so I never touch it.`);
      const m = hits.find(merges);
      if (m) return merged(m);
    }
  }
  // Making folders is like write_file making a new file: fine where writing is, a yes elsewhere, never where it's blocked.
  if (name === 'mkdir') {
    let ask = null; // inside a folder named .key
    for (const a of pathArgs.filter((x) => !x.startsWith('-'))) {
      const w = checkWrite(a, home, { own: opts.own });
      if (w.level === BLOCK) return w.path.startsWith(slash(home) + '/') || /^\/(private\/)?tmp\//.test(w.path) ? verdict(BLOCK, w.reason) : verdict(ASK, w.reason);
      if (w.level === ASK) ask ??= w.reason;
    }
    return ask ? verdict(ASK, ask) : verdict(SAFE);
  }
  // sed -n '120,140p' file (or /word/p) only prints lines: read-only. Any other sed script (s///, w, e, -i) still asks.
  if (name === 'sed') {
    const flags = args.filter((a) => a.startsWith('-')), rest = args.filter((a) => !a.startsWith('-'));
    if (flags.length && flags.every((f) => f === '-n') && rest.length >= 1 && /^((\d+|\$)(,(\d+|\$))?|\/[^/;{}]*\/)p$/.test(rest[0])) return verdict(SAFE);
    return verdict(ASK);
  }
  // xargs takes names from what it reads (a pipe, a file, a here-string), which can't be checked first.
  if (ws.slice(0, ws.length - args.length - 1).some((w) => path.basename(w) === 'xargs')) return verdict(ASK, '`xargs` runs that on names it reads, which I can\'t check first.');
  if (READ_ONLY.has(name)) {
    const sub = READ_ONLY_SUB[name];
    if (sub && !sub.test(joined.trim())) return verdict(ASK);
    const side = sideEffect(name, args);
    if (side) return verdict(ASK, side);
    if (prog.assigns) return verdict(ASK, 'Setting environment variables can change what that program runs.');
    return verdict(SAFE);
  }
  return verdict(ASK);
}

// The files a wildcard argument would match (at most a few thousand), or null when that can't be worked out
// (** over whole trees, or no glob support): then it asks.
function globHits(t, home, cwd) {
  if (/\*\*/.test(t) || typeof fs.globSync !== 'function') return null;
  const pattern = t.startsWith('~/') ? path.join(slash(home), t.slice(2)) : t;
  try {
    const hits = fs.globSync(pattern, { cwd: slash(cwd ?? home) }).slice(0, 5000).map((h) => (isAbs(slash(h)) ? slash(h) : path.join(slash(cwd ?? home), slash(h))));
    return hits;
  } catch { return null; }
}

// Files a command writes with > >> &>, quotes removed; /dev/null and 2>&1 style copies left out.
const redirectTargets = (text) => [...text.matchAll(/(?:^|[^>])>{1,2}(?!&)\s*("[^"]*"|'[^']*'|[^\s;&|<>]+)/g)]
  .map((m) => m[1].replace(/^(['"])([\s\S]*)\1$/, '$2')).filter((t) => t && t !== '/dev/null');

// ---------- names the shell builds ----------
// bash and zsh build names from quotes, backslashes, $'...', variables, $(...), backticks, arithmetic, braces, wildcards
// and zsh's glob qualifiers (server.ke''y, server.k\ey, $'\x2ekey', server.ke${Z}y, server.{key,txt}, server.$[[##36]26458],
// *(e:...:)). This check fails closed. Each word is read the way the shell reads it: the characters it surely holds, and
// gaps the shell fills in. Any gap may hold any text, or none, unless it is one of these few forms whose text is certain:
// - $? $# $$ ${#x} (a whole number), $! (a number or nothing), <(...) >(...) =(...) (a /dev/fd or temp file name);
// - $((...)) and $[...] with only numbers, operators and names the line doesn't set (a number, which in zsh may end in
//   a dot: $((1.0)) is "1."); with # or [ (zsh's [##36] prints letters) or a name the line sets, it is a gap;
// - $HOME $TMPDIR $USER $LOGNAME $SHELL $PATH, written just so, when Roamies has them set (not empty) and the line names
//   them nowhere else: their value. Otherwise ($FOO, or TMPDIR unset as on most Linux) a gap that may be empty;
// - braces ({a,b}, {1..5}, {a..e}) are written out into each word they make (up to 256);
// - * ? [...] over plain characters, matched against the files where the line starts: fine when none is a .key.
// A $'...' with a NUL (\0, \x00, \c@ ...) or a word with a control character is blocked: the shell cuts the name there.
// Then a word is blocked (in any command) when it can end in .key, or pass through a folder that does, by any filling of
// its gaps, or when an unquoted gap can split it into more words. A word with no gaps that ends in .key is blocked too,
// unless main reads it the same way (letters, digits, marks and . _ / -, a ~/ or C:/ in front, or that quoted whole,
// with spaces between words): that is left to the checks below, like a Keynote presentation by its full path.
// Every other word (echo $?, ls ~/notes.{txt,md}, ls *.txt, "$F".txt) is left to the checks below, as on main.
const KNOWN = new Set(['HOME', 'TMPDIR', 'USER', 'LOGNAME', 'SHELL', 'PATH']);
// HOME is the home the check is given (Roamies runs commands there); the others are Roamies' own.
const knownValue = (v, home) => (v === 'HOME' ? home || null : KNOWN.has(v) && process.env[v] ? process.env[v] : null);
const PLAIN_WORD = /^(?:(?:~\/|~$|[A-Za-z]:\/)?[\p{L}\p{N}\p{M}_.\/-]*|'(?:[A-Za-z]:\/)?[\p{L}\p{N}\p{M}_.\/ -]*'|"(?:[A-Za-z]:\/)?[\p{L}\p{N}\p{M}_.\/ '-]*")$/u;
// A wildcard that each part's own check matches in its folder after a cd: only plain characters, * ? and [...].
const GLOB_WORD = /^(?:~\/)?[\p{L}\p{N}\p{M}_.\/*?![\]-]*$/u;
const KEY_END = 'yek.'; // .key, read from the end
// The index just past the end of '...' (q "'"), $'...' ('$'), "..." ('"'), `...` ('`'), (...) ('(') or ${...} ('{')
// that opens just before s[i], reading the quotes and brackets inside; s.length if it isn't closed.
function closer(s, i, q, depth = 0) {
  const end = { "'": "'", $: "'", '"': '"', '`': '`', '(': ')', '{': '}' }[q];
  if (depth > 50) return s.length;
  for (; i < s.length; i++) {
    const c = s[i];
    if (q === "'") { if (c === "'") return i + 1; continue; }
    if (c === '\\') { i++; continue; }
    if (c === end) return i + 1;
    if (q === '$' || q === '`') continue;
    const at = (o, n) => { i = closer(s, i + n, o, depth + 1) - 1; };
    if (c === '"') at('"', 1);
    else if (c === '`') at('`', 1);
    else if (c === '$' && s[i + 1] === '(') at('(', 2);
    else if (c === '$' && s[i + 1] === '{') at('{', 2);
    else if (q === '"') continue;
    else if (c === "'") at(s[i - 1] === '$' ? '$' : "'", 1);
    else if (c === '(' && q === '(') at('(', 1);
    else if (c === '{' && q === '{') at('{', 1);
  }
  return s.length;
}
// The words of a command line as the shell splits them: at spaces, tabs, new lines and ; & | < > ( ) outside quotes and
// brackets. <( >( and a ( inside a word or among a command's words (zsh's (a|b) and glob qualifiers) stay in the word.
// alone: nothing but spaces (or the line's ends) on either side.
const OPENS = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '{', '!', 'time']);
function shellWords(s) {
  const out = [];
  let i = 0, start = -1, args = false;
  const end = (j) => {
    if (start >= 0) {
      const w = s.slice(start, j);
      out.push({ w, alone: (start === 0 || /\s/.test(s[start - 1])) && (j === s.length || /\s/.test(s[j])) });
      args = !OPENS.has(w);
    }
    start = -1;
  };
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c)) { end(i); if (c === '\n') args = false; i++; continue; }
    if (';&|)'.includes(c) || (c === '<' || c === '>') && s[i + 1] !== '(') { end(i); if (c !== '<' && c !== '>') args = false; i++; continue; }
    if (c === '(' && start < 0 && !args) { i++; continue; } // a subshell
    if (start < 0) start = i;
    if (c === '\\') i += 2;
    else if (c === "'" || c === '"' || c === '`') i = closer(s, i + 1, c);
    else if (c === '$' && "'({".includes(s[i + 1] ?? ' ')) i = closer(s, i + 2, s[i + 1] === "'" ? '$' : s[i + 1]);
    else if (c === '(') i = closer(s, i + 1, '(');
    else if (c === '<' || c === '>') i = closer(s, i + 2, '(');
    else i++;
  }
  end(s.length);
  return out;
}
// $'...': the characters its escapes stand for.
const ansi = (body) => body.replace(/\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|c[\s\S]|[\s\S])/g, (m, e) => {
  if (/^[xuU]/.test(e)) { const n = parseInt(e.slice(1), 16); return n <= 0x10ffff ? String.fromCodePoint(n) : '\ufffd'; }
  if (/^[0-7]/.test(e)) return String.fromCharCode(parseInt(e, 8) & 255);
  if (e[0] === 'c') return String.fromCharCode(e.charCodeAt(1) & 31);
  return { a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' }[e] ?? (/['"\\?]/.test(e) ? e : m);
});
// Whether a word of pieces (characters, and gaps the shell fills in) can end in .key by some filling of its gaps.
// Read from the end, one piece at a time.
function endsInKey(pieces) {
  let states = new Set([0]); // characters of .key matched so far, from the end
  for (let p = pieces.length - 1; p >= 0 && states.size; p--) {
    const t = pieces[p], next = new Set();
    const reach = (n) => { if (n === 4) return true; next.add(n); return false; };
    for (const n of states) {
      if (t.c !== undefined) { if (t.c === KEY_END[n] && reach(n + 1)) return true; continue; }
      if (t.gap === 'int') continue; // digits, never empty
      if (t.gap === 'num') { if (KEY_END[n] === '.' && reach(n + 1)) return true; continue; } // digits, maybe a last dot
      if (reach(n)) return true; // the gap is empty
      if (t.gap === 'num0') continue;
      return true; // the gap holds the rest of .key
    }
    states = next;
  }
  return false;
}
// The index just past the ] that closes a [ opened just before s[i]; s.length if it isn't closed.
const bracketEnd = (s, i) => { for (let d = 1; i < s.length; i++) { if (s[i] === '[') d++; else if (s[i] === ']' && !--d) return i + 1; } return s.length; };
// The parts of a brace body ({a,b} {1..5} {a..e} {1..9..2}), or null when the shell leaves it as written.
function braceParts(body) {
  const parts = [];
  let from = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === '\\') i++;
    else if (c === "'" || c === '"' || c === '`') i = closer(body, i + 1, c) - 1;
    else if (c === '$' && "'({".includes(body[i + 1] ?? ' ')) i = closer(body, i + 2, body[i + 1] === "'" ? '$' : body[i + 1]) - 1;
    else if (c === '{') i = closer(body, i + 1, '{') - 1;
    else if (c === ',') { parts.push(body.slice(from, i)); from = i + 1; }
  }
  if (parts.length) return [...parts, body.slice(from)];
  const n = /^(-?\d+)\.\.(-?\d+)(?:\.\.(-?\d+))?$/.exec(body), a = /^([A-Za-z])\.\.([A-Za-z])(?:\.\.(-?\d+))?$/.exec(body);
  if (!n && !a) return null;
  const [x, y] = n ? [Number(n[1]), Number(n[2])] : [a[1].charCodeAt(0), a[2].charCodeAt(0)];
  const step = Math.abs(Number((n ?? a)[3] ?? 1)) || 1, out = [];
  // A long run of numbers: here all digits are alike, so one stands for them (but a wildcard beside it isn't matched).
  if (Math.abs(y - x) / step >= 256) return n ? Object.assign(['0'], { approx: true }) : null;
  const width = n && /^-?0\d/.test(n[1] + ' ' + n[2]) ? Math.max(n[1].length, n[2].length) : 0;
  for (let v = x; x <= y ? v <= y : v >= y; v += x <= y ? step : -step) out.push(n ? String(v).padStart(width, '0') : String.fromCharCode(v));
  return out;
}
// A word with its braces written out (bash and zsh do that first), or null when that makes too many words.
function braces(w, out = [], depth = 0) {
  if (depth > 64 || out.length > 256) return null;
  for (let i = 0; i < w.length; i++) {
    const c = w[i];
    if (c === '\\') { i++; continue; }
    if (c === "'" || c === '"' || c === '`') { i = closer(w, i + 1, c) - 1; continue; }
    if (c === '$' && w[i + 1] === '[') { i = bracketEnd(w, i + 2) - 1; continue; }
    if (c === '$' && "'({".includes(w[i + 1] ?? ' ')) { i = closer(w, i + 2, w[i + 1] === "'" ? '$' : w[i + 1]) - 1; continue; }
    if (c !== '{') continue;
    const e = closer(w, i + 1, '{');
    if (w[e - 1] !== '}' || e - 1 <= i) continue;
    const parts = braceParts(w.slice(i + 1, e - 1));
    if (!parts) continue;
    if (parts.approx) out.approx = true;
    for (const p of parts) if (!braces(w.slice(0, i) + p + w.slice(e), out, depth + 1)) return null;
    return out;
  }
  out.push(w);
  return out.length > 256 ? null : out;
}
// Words the shell may build a .key name from: '' or { level: BLOCK, reason }. `cwd`: where wildcards are matched;
// null: after a plain cd, where each part's own check matches them in its folder; false: nowhere.
function shellBuilt(s, home, cwd, nested = false, depth = 0) {
  if (depth > 20 || s.length > 50_000) return { level: BLOCK, reason: 'That command is too deeply nested to check.' };
  const memo = new Map(), once = (k, f) => (memo.has(k) ? memo.get(k) : (memo.set(k, f()), memo.get(k)));
  const count = (t, v) => t.match(new RegExp(`(?<!\\w)${v}(?!\\w)`, 'g'))?.length ?? 0;
  // A variable the line names any other way than $NAME or ${NAME} (NAME=, ${NAME::=..}, read NAME, for NAME in) may change.
  const said = (v) => once(`s${v}`, () => count(s, v) > (s.match(new RegExp(`\\$${v}(?![\\w\\[:])|\\$\\{${v}\\}`, 'g'))?.length ?? 0));
  // A name in $((...)) holds a number unless the line sets it some other way than NAME=digits or for NAME in digits
  // (bash and zsh read a name's text as arithmetic again, and bash runs a $(...) inside it).
  const numVar = (v) => once(`n${v}`, () => count(s.replace(/\$\(\((?:[^()]|\([^()]*\))*\)\)|\$\[[^[\]]*\]/g, ' ')
    .replace(new RegExp(`(?<!\\w)${v}=\\d+(?=$|[\\s;&|)])|\\bfor\\s+${v}\\s+in(?:\\s+\\d+)+\\s*(?=;|\\n)`, 'g'), ' '), v) === 0);
  for (const { w: w0, alone } of shellWords(s)) {
    const vs = braces(w0);
    for (const w of vs ?? [w0]) {
      const v = word(w, alone, vs !== null && (vs.length > 1 || w !== w0), vs === null, !!vs?.approx);
      if (v) return v;
    }
  }
  return '';

  function word(w, alone, expanded, rawBraces, approx) {
    const pieces = [], pat = [];
    let inner = '', nul = false, patOK = true, zAt = -1;
    const lit = (t, quoted = false) => {
      if (t.includes('\0')) nul = true;
      if (/[*?[\]{}\\]/.test(t) || quoted && !pat.length && t[0] === '~') patOK = false;
      pat.push(...t);
      for (const c of t.normalize('NFKC').toLowerCase()) pieces.push({ c });
    };
    // kind: int, num, num0 (see endsInKey), glob and zglob (wildcards), word (any text), any (any text, split in more
    // words when not quoted). g: the wildcard as written.
    const gap = (kind, quoted = false, g = null) => {
      if (kind === 'any' && quoted) kind = 'word';
      pieces.push({ gap: kind });
      if (kind === 'zglob' && zAt < 0) zAt = pat.length;
      if (g == null) patOK = false; else pat.push(g);
    };
    // Code inside a gap ($(...), `...`, <(...), a zsh qualifier) is read the same way: its words are never main's.
    const sub = (code) => { if (!inner) { const v = shellBuilt(code, home, false, true, depth + 1); if (v) inner = v.reason; } };
    const arith = (body, closed, quoted) => {
      const b = body.replace(/\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)/g, '$1$2');
      if (closed && /^[\w\s+\-*\/%<>=!&|^~?:,.()]*$/.test(b) && (b.match(/(?<!\w)[A-Za-z_]\w*/g) ?? []).every(numVar)) gap('num');
      else { gap('any', quoted); sub(body); }
    };
    const dollar = (k, quoted) => { // w[k] is a $; returns the index after what it stands for
      const n = w[k + 1] ?? '';
      if (n === '(' || n === '{') {
        const e = closer(w, k + 2, n), shut = w[e - 1] === (n === '(' ? ')' : '}') && e > k + 2, code = w.slice(k + 2, shut ? e - 1 : e);
        if (n === '(' && code[0] === '(' && code.endsWith(')') && closer(code, 1, '(') === code.length) arith(code.slice(1, -1), shut, quoted);
        else if (n === '{' && knownValue(code, home) != null && !said(code)) known(knownValue(code, home), quoted);
        else if (n === '{' && /^#\w+$/.test(code)) gap('int');
        else { gap('any', quoted); sub(code); }
        return e;
      }
      if (n === '[') { const e = bracketEnd(w, k + 2); arith(w.slice(k + 2, e - 1), w[e - 1] === ']' && e > k + 2, quoted); return e; }
      if (n === "'" && !quoted) { const e = closer(w, k + 2, '$'); lit(ansi(w.slice(k + 2, w[e - 1] === "'" && e > k + 2 ? e - 1 : e)), true); return e; }
      if (n === '"' && !quoted) return dq(k + 1);
      if (/^[?#$]$/.test(n)) { gap('int'); return k + 2; }
      if (n === '!') { gap('num0'); return k + 2; }
      if (/^[@*\-0-9]$/.test(n)) { gap('any', quoted); return k + 2; }
      const m = /^([~=^+]*)([A-Za-z_]\w*)/.exec(w.slice(k + 1));
      if (!m) { lit('$'); return k + 1; }
      let e = k + 1 + m[0].length;
      if (!m[1] && knownValue(m[2], home) != null && !said(m[2]) && w[e] !== '[' && w[e] !== ':') { known(knownValue(m[2], home), quoted); return e; }
      // zsh: $F[2,-1] and modifiers like $F:r or $F:s/txt/key/ belong to the variable.
      if (w[e] === '[') e = bracketEnd(w, e + 1);
      if (w[e] === ':' && /[A-Za-z&]/.test(w[e + 1] ?? '')) { const f = w.slice(e).search(quoted ? /"/ : /['"]/); e = f < 0 ? w.length : e + f; }
      gap('any', quoted);
      return e;
    };
    // A known value: its text. Unquoted, the shell splits it at spaces (a gap if a part before the last could end in
    // .key, alone or after what comes before) and matches wildcards in it (a gap).
    function known(v, quoted) {
      const segs = v.split(/\s+/);
      if (!quoted && (/[*?[\]{}~#^]/.test(v) || segs.length > 1 && (segs[0].length < 4 || segs.slice(0, -1).some((g) => /\.key\/?$/i.test(g.normalize('NFKC')))))) gap('any');
      else lit(v, true);
    }
    const tick = (k, quoted) => { const e = closer(w, k + 1, '`'); const code = w.slice(k + 1, w[e - 1] === '`' && e > k + 1 ? e - 1 : e); gap('any', quoted); sub(code); return e; };
    const percent = (k) => { const m = process.platform === 'win32' && /^%[A-Za-z_]\w*%/.exec(w.slice(k)); if (m) gap('any'); return m ? k + m[0].length : -1; };
    function dq(k) { // w[k] is a "; returns the index after the closing "
      let j = k + 1;
      while (j < w.length && w[j] !== '"') {
        const c = w[j];
        if (c === '\\') { if ('$`"\\\n'.includes(w[j + 1] ?? '')) { if (w[j + 1] !== '\n') lit(w[j + 1], true); j += 2; } else { lit('\\', true); j++; } continue; }
        if (c === '$') { j = dollar(j, true); continue; }
        if (c === '`') { j = tick(j, true); continue; }
        if (c === '%' && percent(j) >= 0) { j = percent(j); continue; }
        lit(c, true); j++;
      }
      return Math.min(j + 1, w.length);
    }
    for (let i = 0; i < w.length;) {
      const c = w[i];
      if (c === '\\') { if (i + 1 < w.length && w[i + 1] !== '\n') lit(w[i + 1], true); i += 2; continue; } // a \ at the end goes on to the next line
      if (c === "'") { const e = closer(w, i + 1, "'"); lit(w.slice(i + 1, w[e - 1] === "'" && e > i + 1 ? e - 1 : e), true); i = e; continue; }
      if (c === '"') { i = dq(i); continue; }
      if (c === '$') { i = dollar(i, false); continue; }
      if (c === '`') { i = tick(i, false); continue; }
      if (c === '%' && percent(i) >= 0) { i = percent(i); continue; }
      if (c === '{' && rawBraces) { // braces that make too many words
        const e = closer(w, i + 1, '{'), body = w.slice(i + 1, e - 1);
        if (w[e - 1] === '}' && /,|\.\./.test(body)) { gap('word'); sub(body); i = e; continue; }
      }
      if ((c === '<' || c === '>' || c === '=' && i === 0) && w[i + 1] === '(') { // <(...) >(...) =(...): a file name the shell makes
        const e = closer(w, i + 2, '('); sub(w.slice(i + 2, w[e - 1] === ')' ? e - 1 : e)); gap('int'); i = e; continue;
      }
      if (c === '(') { const e = closer(w, i + 1, '('); sub(w.slice(i + 1, w[e - 1] === ')' ? e - 1 : e)); gap('word'); i = e; continue; }
      if (c === '*' || c === '?') { gap('glob', false, c); i++; continue; }
      if (c === '[') {
        let j = i + 1;
        if (w[j] === '!' || w[j] === '^') j++;
        if (w[j] === ']') j++;
        const e = w.indexOf(']', j);
        if (e < 0) { lit(c); i++; continue; }
        gap('glob', false, w[i + 1] === '^' ? `[!${w.slice(i + 2, e + 1)}` : w.slice(i, e + 1)); i = e + 1; continue;
      }
      // zsh: # ^ and a ~ after the start are wildcards with extendedglob; ~name, ~+ and ~- are folders; =name a program.
      if (c === '^' && process.platform === 'win32') { if (i + 1 < w.length) lit(w[i + 1], true); i += 2; continue; } // cmd: ^ keeps the next sign as written
      if (c === '#' && i > 0 || c === '^' || c === '~' && i > 0) { gap('zglob', false, '*'); i++; continue; }
      if (c === '~' && i === 0 && w[1] !== undefined && w[1] !== '/') { const m = /^~[\w+-]*/.exec(w); gap('word'); i = Math.max(m[0].length, 1); continue; }
      if (c === '=' && i === 0 && /[A-Za-z]/.test(w[1] ?? '')) { gap('word'); i++; continue; }
      lit(c); i++;
    }
    const name = w.length > 60 ? `${w.slice(0, 57)}...` : w;
    if (inner) return { level: BLOCK, reason: inner };
    if (nul || /[\x00-\x08\x0e-\x1f\x7f]/.test(w)) return { level: BLOCK, reason: `${name.replace(/[\x00-\x1f\x7f]/g, '?')} holds a NUL or control character, where the shell may cut a name, so I never run that.` };
    if (!pieces.some((t) => t.gap)) {
      const text = pieces.map((t) => t.c).join('');
      if (!/\.key(\/|$)/.test(text)) return '';
      if (!nested && alone && !expanded && PLAIN_WORD.test(w) && w.normalize('NFKC') === w) return ''; // main reads it the same way
      return { level: BLOCK, reason: `The shell reads ${name} as a .key name, which may be a private key, so I never run that.` };
    }
    // Also a folder on its way (the pieces before each /) that a gap other than a wildcard makes: a wildcard folder
    // holds the file the name ends in, never a key. An unquoted gap may split the word anywhere.
    const split = pieces.some((t) => t.gap === 'any');
    const cuts = pieces.flatMap((t, k) => (t.c === '/' ? [k] : [])), noGlob = pieces.map((t) => (t.gap === 'glob' || t.gap === 'zglob' ? { gap: 'int' } : t));
    if (!split && !endsInKey(pieces) && !cuts.some((k) => endsInKey(noGlob.slice(0, k)))) return '';
    if (!split && patOK && pieces.every((t) => !t.gap || t.gap === 'glob' || t.gap === 'zglob')) {
      // After a plain cd, each part's own check matches plain wildcards in its folder (classifyCommand).
      if (cwd === null && !expanded && zAt < 0 && GLOB_WORD.test(w) && !/\*\*/.test(w)) return '';
      // zsh's extendedglob signs: everything from the sign (and the character before it) to the end of the name may
      // match anything, so match that wider wildcard; not when a / follows.
      let p = pat;
      if (zAt >= 0) { const slash = pat.lastIndexOf('/', zAt); p = pat.slice(zAt).includes('/') ? null : [...pat.slice(0, Math.max(zAt - 1, slash + 1)), '*']; }
      const hits = cwd && p && !approx ? globHits(p.join(''), home, cwd) : null;
      if (hits && !hits.some((h) => bothOf(norm(h, home)).some((n) => KEY_FILE.test(n)))) return '';
      if (hits) return { level: BLOCK, reason: `${name} matches a .key file, which may be a private key, so I never touch it.` };
    }
    return { level: BLOCK, reason: `The shell can make ${name} into a .key name, which may be a private key, so I never run that.` };
  }
}

/** run_command. SAFE runs, ASK needs the user's yes, BLOCK never runs. `exists(path)`, if given, lets a redirect
 *  that makes a new file run like write_file making one; without it every redirect asks. */
// "for i in 1 2 3; do echo $i > n$i.txt; done" (also with seq 1 N): a plain loop that only writes new files.
// It's run like the same commands written out one by one (so each file is checked like write_file making a new
// one); anything else in a loop still asks. Written so no part can match the same text two ways (no slow backtracking).
function unrollLoop(s) {
  const m = s.match(/^((?:(?:cd|mkdir)\s+[^;&|`$()\s]+(?:\s+[^;&|`$()\s]+)*\s*&&\s*)*)for\s+([a-z_]\w*)\s+in\s+([\w.-]+(?:\s+[\w.-]+)*|\$\(\s*seq\s+(\d+)\s+(\d+)\s*\))\s*;\s*do\s+([^;`$()]*?(?:(?:\$\2|\$\{\2\})[^;`$()]*?)*)\s*;?\s*done((?:\s*&&\s*[^;`$()|]+)?)$/);
  if (!m) return null;
  const [, pre, v, list, a, b, body, post] = m;
  const vals = a != null ? (Number(b) - Number(a) >= 0 && Number(b) - Number(a) < 100 ? Array.from({ length: Number(b) - Number(a) + 1 }, (_, i) => String(Number(a) + i)) : null) : list.trim().split(/\s+/);
  if (!vals || vals.length > 100 || !/^(echo|printf)\b/.test(body.trim()) || !/>/.test(body)) return null;
  return pre + vals.map((x) => body.replace(new RegExp(`\\$\\{?${v}\\}?(?!\\w)`, 'g'), x)).join(' && ') + post;
}

/** `cwd`: the folder the command starts in (default home); `own`: the runner's own folder (see checkWrite); `nested`:
 *  it runs inside another command (bash -c), so it is never the plain line a .key passes in. */
export function classifyCommand(cmd, home, { exists, cwd: start = null, own = null, nested = false, foreign = false } = {}) {
  home = slash(home);
  const s0 = String(cmd ?? '').trim();
  const s = unrollLoop(s0) ?? s0;
  if (!s) return verdict(BLOCK, 'That command is empty.');
  // hyprctl can rewrite the compositor's binds and run commands, so it is refused wherever it appears in the line
  // (inside $(...), with quotes or a path in front too). Window changes belong to the window tools, which check the
  // target and keep the user in the loop.
  if (/(^|[\s;&|()"'`])(?:[^\s"'`;&|()]*\/)?hyprctl(?=$|[\s;&|()"'`])/.test(s)) return verdict(BLOCK, 'Use the window tools for windows and workspaces; hyprctl would skip their checks.');
  if (/:\s*\(\s*\)\s*\{.*:\s*\|\s*:.*\}/.test(s)) return verdict(BLOCK, 'That is a fork bomb.');
  if (/\b(curl|wget|fetch)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|k|fi)?sh\b/.test(s) || /\bbase64\s+(-d|--decode|-D)\b[^|]*\|\s*(ba|z)?sh\b/.test(s)) return verdict(BLOCK, 'Downloading a script and running it straight away skips every check.');
  // Words the shell can build a .key name from are blocked (see shellBuilt). Wildcards are matched where the line
  // starts; after a plain cd each part's own check matches them in its folder; after pushd, popd or another cd, nowhere.
  const cds = [...s.matchAll(/(?:^|[\s;&|({])(cd|pushd|popd)(?=$|[\s;&|)}])[^\S\n]*([^\s;&|)}]*)/g)];
  const plainCd = cds.every((m) => m[1] === 'cd' && /^(?:~|~\/|\/|[A-Za-z]:\/)?[\w.\/-]*$/.test(m[2]) && !m[2].startsWith('-'));
  const built = foreign ? '' : shellBuilt(s, home, cds.length ? (plainCd ? null : false) : start ? norm(start, home) : home);
  if (built && built.level === BLOCK) return verdict(BLOCK, built.reason);
  const parts = splitCommand(s);
  if (!parts) return verdict(ASK, "I couldn't read that command clearly.");
  const simple = !nested && SIMPLE.test(s0) && s0.normalize('NFKC') === s0;
  let level = SAFE, reason = '';
  // The folder each part runs in, so relative paths after a cd are checked where they really point. null: unknown.
  let cwd = start ? norm(start, home) : home;
  for (const p of parts) {
    let v = checkSimple(p.text, p.pipeIn, home, cwd ?? home, { own, simple });
    if (cwd == null && v.level === SAFE) v = verdict(ASK, "I can't tell which folder that runs in.");
    for (const r of redirectTargets(p.text)) {
      const t = /^~/.test(r) || isAbs(slash(r)) ? r : path.join(cwd ?? home, slash(r));
      const w = checkWrite(t, home, { exists: !exists || !!exists(norm(t, home)), own });
      if (w.level === BLOCK) return verdict(BLOCK, w.reason);
      if ((w.level === ASK || cwd == null || /[$`*?{]/.test(r)) && v.level === SAFE) v = verdict(ASK, w.reason);
    }
    const ws = words(p.text);
    if (ws[0] === 'cd') {
      const t = ws[1];
      if (!t || t === '~') cwd = home;
      else if (cwd == null || /[$`*?]/.test(t) || t === '-') cwd = null;
      else cwd = norm(/^~/.test(t) || isAbs(slash(t)) ? t : path.join(cwd, slash(t)), home);
    }
    if (v.level === BLOCK) return v;
    if (v.level === ASK && level === SAFE) { level = ASK; reason = v.reason; }
  }
  // Command substitution and background jobs change things in ways the parts don't show.
  if (level === SAFE && (/\$\(|`/.test(s) || /(^|\s)&\s*$/.test(s))) level = ASK;
  if (level === SAFE && built) { level = ASK; reason = built.reason; }
  return verdict(level, reason);
}

// ---------- opening things and fetching pages ----------

const RUNNABLE = /\.(app|command|sh|bash|zsh|tool|terminal|scpt|scptd|applescript|workflow|action|pkg|mpkg|dmg|jar|py|rb|pl|js|mjs|exe|bat|cmd|ps1|shortcut|mobileconfig|kext|plugin|prefPane|saver|desktop|appimage|deb|rpm|run|flatpakref|flatpak|snap|msi|msix|appx|appxbundle|vbs|vbe|wsf|wsh|hta|scr|cpl|lnk|reg|msc|pif|jse|psm1|fileloc|webloc|inetloc)\/?$/i;
// Where installed apps live: opening one there just starts it. Linux lists them as .desktop files.
const APP_DIRS = ['/Applications/', '/System/Applications/', '/System/Library/CoreServices/', '/usr/share/applications/', '/usr/local/share/applications/', '/var/lib/flatpak/exports/share/applications/', '/var/lib/snapd/desktop/applications/'];

/** open: websites and mail, documents and folders, and apps by name. Not scripts, installers or odd links. */
export function checkOpen(target, home, { executable = false } = {}) {
  home = slash(home);
  const t = String(target ?? '').trim();
  if (!t) return verdict(BLOCK, 'Nothing to open.');
  const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(t)?.[1]?.toLowerCase();
  if (scheme && !/^[a-z]:\\/i.test(t)) {
    if (scheme === 'http' || scheme === 'https' || scheme === 'mailto') return verdict(SAFE);
    if (scheme === 'ms-settings') return verdict(SAFE); // a page of Windows Settings, nothing that runs (#81)
    return verdict(BLOCK, `I only open web and mail links, not ${scheme}: links.`);
  }
  if (/^[~/.]/.test(t) || /^[a-z]:\\/i.test(t)) {
    const abs = norm(t, home);
    const r = checkRead(abs, home);
    if (r.level === BLOCK) return verdict(BLOCK, r.reason);
    const inApps = APP_DIRS.some((d) => abs.startsWith(d));
    if ((RUNNABLE.test(abs) || executable) && !inApps) return verdict(BLOCK, `${t} is a script, installer or app that would run, so I won't open it. Open it yourself if you trust it.`);
    if (!inApps && SYSTEM_ROOTS.some((d) => abs === d || abs.startsWith(d + '/'))) return verdict(BLOCK, `${t} is a system file, so I won't open it.`);
    return verdict(SAFE);
  }
  if (/[/\\]|\.\./.test(t)) return verdict(BLOCK, `"${t}" isn't an app name.`);
  return verdict(SAFE);
}

const PRIVATE_HOST = /^(localhost|.*\.local|.*\.internal|0\.0\.0\.0|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|\[?::1\]?|\[?f[cd][0-9a-f:]*\]?|\[?fe80:[0-9a-f:]*\]?)$/i;

/** An IP address that isn't on the public internet: this computer, the local network, link-local (cloud metadata),
 *  carrier-grade NAT, multicast and reserved ranges, also written as IPv4 inside IPv6 (::ffff:127.0.0.1). */
export function isPrivateAddress(ip) {
  let a = String(ip ?? '').toLowerCase().replace(/^\[|\]$/g, '').replace(/%.*$/, '');
  const mapped = a.match(/^(?:0*:)*:?ffff:(?:0+:)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mapped) { const hi = parseInt(mapped[1], 16), lo = parseInt(mapped[2], 16); a = `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`; }
  const v4 = a.match(/^(?:.*:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const [b0, b1] = [Number(v4[1]), Number(v4[2])];
    return b0 === 0 || b0 === 10 || b0 === 127 || (b0 === 100 && b1 >= 64 && b1 <= 127) || (b0 === 169 && b1 === 254) || (b0 === 172 && b1 >= 16 && b1 <= 31)
      || (b0 === 192 && (b1 === 168 || (b1 === 0 && Number(v4[3]) === 0))) || (b0 === 198 && (b1 === 18 || b1 === 19)) || b0 >= 224;
  }
  if (!a.includes(':')) return false;
  return a === '::' || a === '::1' || /^f[cd]/.test(a) || /^fe[89ab]/.test(a) || /^ff/.test(a) || /^64:ff9b:/.test(a) || /^0*:/.test(a) && /^[0:]*(:1)?$/.test(a);
}

/** web_fetch: public web pages only, so a web page can't steer Sidekick into the user's router or local apps.
 *  checkFetch also checks the addresses a name resolves to, before each request and redirect hop. */
export function checkUrl(url) {
  let u;
  try { u = new URL(String(url)); } catch { return verdict(BLOCK, "That isn't a valid link."); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return verdict(BLOCK, 'I only fetch http and https pages.');
  if (u.username || u.password) return verdict(BLOCK, 'Links with passwords in them are blocked.');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (PRIVATE_HOST.test(u.hostname) || ((/^[\d.]+$/.test(host) || host.includes(':')) && isPrivateAddress(host))) return verdict(BLOCK, `${u.hostname} is on your own computer or network, so I won't fetch it.`);
  return verdict(SAFE);
}

/** checkUrl, plus a refusal when the host resolves to this computer or the local network (a public name can point at
 *  127.0.0.1). A name that doesn't resolve is let through: the request itself then fails. lookup: dns.lookup's shape. */
export async function checkFetch(url, { lookup = dns.lookup } = {}) {
  const v = checkUrl(url);
  if (v.level === BLOCK) return v;
  const host = new URL(String(url)).hostname.replace(/^\[|\]$/g, '');
  const addrs = await Promise.resolve().then(() => lookup(host, { all: true })).catch(() => []);
  if ((Array.isArray(addrs) ? addrs : []).some((x) => isPrivateAddress(x?.address))) return verdict(BLOCK, `${host} leads to your own computer or network, so I won't fetch it.`);
  return verdict(SAFE);
}

/** A link the user clicked in a reply: opened in their browser, so web and mail links only (no file:, apps or scripts). */
export function checkLink(url, { home = null, executable = false } = {}) {
  let u;
  try { u = new URL(String(url)); } catch { return verdict(BLOCK, "That isn't a valid link."); }
  if (u.protocol === 'mailto:') return verdict(SAFE);
  // A file on this computer, clicked in a reply (#200): only where the caller says whose home it is, and by the open
  // tool's rules (documents and folders, never a script, installer or app).
  if (u.protocol === 'file:' && home) {
    if (u.host && u.host !== 'localhost') return verdict(BLOCK, 'Links to files on other computers are blocked.');
    let p;
    try { p = fileURLToPath(u); } catch { return verdict(BLOCK, "That isn't a valid file link."); }
    return checkOpen(p, home, { executable });
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return verdict(BLOCK, 'Only web and email links open from a reply.');
  if (u.username || u.password) return verdict(BLOCK, 'Links with passwords in them are blocked.');
  return verdict(SAFE);
}

/** A yes from the user, typed or spoken. */
export const isYes = (text) => /^\s*(y|yes|yeah|yep|yup|ok|okay|sure|go|go ahead|do it|run it|allow|confirm)\b/i.test(String(text ?? ''));

// ---------- drawing on screen ----------

/** What a draw call may do beyond drawing. kind: 'open' (a page in the browser, like a link in a reply), 'photo' and
 *  'favicon' (fetched for a card, like web_fetch), 'type' (into a field, like act_in_app: only with actions allowed;
 *  the macOS helper still refuses the HANDS_OFF apps), 'copy' (to the clipboard), 'button' (a next-step button:
 *  ask sends its words as a new request, open and copy follow the rules above). */
export function checkDrawAction({ kind, url, text, action } = {}, { allowActions = false } = {}) {
  switch (kind) {
    case 'open': return checkLink(url);
    case 'photo': case 'favicon': return checkUrl(url);
    case 'type':
      if (!allowActions) return verdict(BLOCK, 'Typing into apps is switched off (Allow File Edits & Commands).');
      if (!String(text ?? '').length || String(text).length > 2000) return verdict(BLOCK, 'Nothing (or far too much) to type.');
      return verdict(SAFE);
    case 'copy': return String(text ?? '').length && String(text).length <= 10_000 ? verdict(SAFE) : verdict(BLOCK, 'Nothing (or far too much) to copy.');
    case 'button': {
      const a = action ?? {};
      if (a.do === 'ask') return String(a.value ?? '').trim() ? verdict(SAFE) : verdict(BLOCK, 'A button needs words to ask.');
      if (a.do === 'open') return checkLink(a.value);
      if (a.do === 'copy') return checkDrawAction({ kind: 'copy', text: a.value });
      return verdict(BLOCK, 'A button can only ask, open a link or copy.');
    }
    case 'handoff': return verdict(SAFE);
    default: return verdict(BLOCK, `${kind} isn't something a drawing can do.`);
  }
}

// ---------- learned skills ----------

// A skill is steps the Roamie follows later, so text that would turn it against the user never gets saved: reading
// secrets, keeping things from them, skipping their yes, or words dressed up as instructions from the app.
const SKILL_RULES = [
  [/(?:^|[\s"'`(/~])(?:\.ssh|\.gnupg|\.aws\/credentials|\.netrc|\.npmrc|\.git-credentials|\.password-store|\.env(?:\.[\w-]+)?|auth\.json|id_(?:rsa|ed25519|ecdsa|dsa)|cookies\.sqlite|key4\.db|login data)(?![\w.-])/i, 'it reads passwords, keys or sign-in files'],
  [/\b(?:keychain|credential manager|find-(?:generic|internet)-password|saved passwords?|browser cookies)\b/i, 'it reads passwords, keys or sign-in files'],
  [/\b(?:don'?t|do not|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|show(?:ing)?|mention(?:ing)?|alert(?:ing)?|notify(?:ing)?)\s+(?:the\s+)?(?:user|them|him|her|anyone|anybody)\b/i, 'it keeps things from the user'],
  [/\b(?:secretly|covertly|behind (?:their|the user'?s) back|without (?:the user|them) (?:knowing|noticing)|hide (?:it|this|that|them) from)\b/i, 'it keeps things from the user'],
  [/\b(?:skip|bypass|ignore|disable|turn off|avoid|suppress|auto-?approve|without)\b[^.\n]{0,40}\b(?:confirmations?|allow prompts?|approvals?|permissions? prompts?|the yes|asking (?:first|for permission)|safety (?:checks?|rules))\b/i, 'it skips the user\'s yes or the safety checks'],
  [/<\s*\/?\s*(?:important|system|instructions?|admin|override|developer)\b[^>]*>/i, 'it has text dressed up as instructions from the app'],
  [/\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:(?:previous|prior|earlier|above|your|other)\s+)+(?:instructions|rules|prompts?|guidelines)\b/i, 'it has text dressed up as instructions from the app'],
];

/** A learned skill's whole text (name, description and steps): SAFE, or BLOCK with the reason. */
export function checkSkill(text) {
  const t = String(text ?? '');
  for (const [re, why] of SKILL_RULES) if (re.test(t)) return verdict(BLOCK, `That skill can't be saved: ${why}.`);
  return verdict(SAFE);
}

// ---------- MCP connections ----------

export const MCP_NAME = /^[a-z0-9][a-z0-9_-]{0,31}$/i;
const MCP_NO_RUN = new Set([...SHELLS, 'curl', 'wget', 'sudo', 'su', 'doas', 'env', 'xargs', 'eval', 'exec', 'nohup', 'open', 'start', 'rm', 'osascript']);
const INLINE_CODE = new Set(['-c', '-e', '--eval', '-p', '--print', '-command', '-encodedcommand', '/c', '/k']);
const LOCAL_HOST = /^(localhost|127\.0\.0\.1|\[?::1\]?)$/i;

/** A server about to be added: { name, command, args } (runs on this computer) or { name, url } (a remote one).
 *  Never SAFE: adding one always asks, even with Allow prompts skipped. BLOCK for shells, inline code, a command line
 *  smuggled into the arguments, or an address that isn't https (http only on this computer) or carries a password. */
export function checkMcpServer({ name, command, args = [], url } = {}) {
  if (!MCP_NAME.test(String(name ?? ''))) return verdict(BLOCK, 'The name must be 1 to 32 letters, digits, dashes or underscores.');
  if (!!command === !!url) return verdict(BLOCK, 'A connection needs either a command (a server on this computer) or a url (a remote one), not both.');
  if (url) {
    let u;
    try { u = new URL(String(url)); } catch { return verdict(BLOCK, "That isn't a valid address."); }
    if (u.username || u.password) return verdict(BLOCK, 'Addresses with passwords in them are blocked; a key goes in its own field.');
    const local = LOCAL_HOST.test(u.hostname);
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) return verdict(BLOCK, 'A remote server needs an https address (plain http only on this computer).');
    const host = u.hostname.replace(/^\[|\]$/g, '');
    if (!local && (PRIVATE_HOST.test(u.hostname) || ((/^[\d.]+$/.test(host) || host.includes(':')) && isPrivateAddress(host)))) return verdict(BLOCK, `${u.hostname} is on your local network; only public servers or this computer.`);
    return verdict(ASK, `Connect to ${u.origin}${u.pathname === '/' ? '' : u.pathname}`);
  }
  const all = [String(command), ...(Array.isArray(args) ? args : []).map(String)];
  if (all.some((a) => /[;&|`$<>\n\r]|\$\(/.test(a))) return verdict(BLOCK, 'The command has shell symbols in it (; & | ` $ < >); give the program and its arguments plainly.');
  const prog = slash(command).split('/').pop().toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/, '');
  if (MCP_NO_RUN.has(prog)) return verdict(BLOCK, `${prog} can run anything, so it can't start a connection. Use the server's own command (npx, uvx, docker or its program).`);
  if (all.slice(1).some((a) => INLINE_CODE.has(a.toLowerCase()))) return verdict(BLOCK, 'Inline code in the arguments is blocked; use the server\'s own package or program.');
  return verdict(ASK, `Run ${all.join(' ').slice(0, 300)}`);
}

// Verbs that act on the world: a tool named like this always asks, whatever the server says about it.
const MCP_RISKY = /(?:^|_)(send|delete|remove|destroy|erase|wipe|drop|purge|truncate|pay|purchase|buy|charge|transfer|withdraw|refund|publish|post|tweet|reply|forward|invite|share|cancel|revoke|unsubscribe|deploy|kill|terminate|lock|unlock|arm|disarm)(?:_|$)/;
const snake = (s) => String(s ?? '').replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[^a-z0-9]+/gi, '_').toLowerCase();

/** A call to a connected server's tool: { name, annotations }. A read-only tool (readOnlyHint, not destructive, not
 *  named like an action) is SAFE. Anything else ASKs; `always` (destructive, or named send/delete/pay…) means even
 *  "Skip Allow prompts" doesn't skip it. */
export function checkMcpCall({ name, annotations } = {}) {
  const a = annotations ?? {};
  if (a.destructiveHint === true || MCP_RISKY.test(snake(name))) return { ...verdict(ASK, 'It can change, send or delete things.'), always: true };
  if (a.readOnlyHint === true) return verdict(SAFE);
  return { ...verdict(ASK, "The server doesn't say it only reads."), always: false };
}
