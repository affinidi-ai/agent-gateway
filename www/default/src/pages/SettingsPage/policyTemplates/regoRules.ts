import type { PolicyDecision, PolicyType } from './types';

type RuleKind = 'allow' | 'deny' | 'helper';

export interface PolicyRule {
  /** The rule's head, such as `allow` or `jwt_claim_values(v)`. */
  head: string;
  kind: RuleKind;
  /** First and last line of the rule, counted from 1. */
  startLine: number;
  endLine: number;
  /** The rule on one line, shortened, without comments. */
  summary: string;
  /** The rule's code lines, trimmed, with comments removed and strings kept. */
  code: string[];
}

export type RuleSource = { kind: 'editor' } | { kind: 'template'; name: string };

export interface RuleGroup {
  source: RuleSource;
  /** For a template group, from its `# Inserted from template` line to its end line. */
  startLine: number;
  endLine: number;
  rules: PolicyRule[];
}

export type ParsedPolicy =
  | {
      ok: true;
      defaultDecision: PolicyDecision | null;
      groups: RuleGroup[];
      /**
       * The Rego imports a `data` path, or reads its own package (or a parent) as a whole
       * document, so a rule can be read under a name no reference scan sees.
       */
      readsPackageDocument: boolean;
    }
  | { ok: false };

export const TEMPLATE_BEGIN_PREFIX = '# Inserted from template: ';
export const TEMPLATE_END_PREFIX = '# End of template: ';

const BEGIN_MARKER = /^\s*#\s*Inserted from template:\s*(.*)$/;
const END_MARKER = /^\s*#\s*End of template:/;

/** True for a `# Inserted from template:` or `# End of template:` comment line. */
function isTemplateMarker(line: string): boolean {
  return BEGIN_MARKER.test(line) || END_MARKER.test(line);
}
const DEFAULT_ALLOW = /^default\s+allow\s*:?=\s*(true|false)\b/;
const DEFAULT_ALLOW_TRUE = /^(\s*default\s+allow\s*:?=\s*)true\b/;
const ALLOW_ALL_COMMENT = /^[ \t]*# Allow all traffic by default[ \t]*\r?$/;
const OPEN_ENDING = /((^|[^\w.])(if|else|contains)|:=|=|,)$/;
const CLOSED_STATEMENT = /^(package|import)\s/;
const CONTINUING_START = /^((if|contains|else)\b|:?=(?!=)|\{)/;
const REGO_KEYWORD =
  /^(as|contains|default|else|every|false|if|import|in|not|null|package|some|true|with)$/;
const SUMMARY_LENGTH = 90;
const DENY_REASON = 'deny_reason';
const STRING_LITERAL = /"(?:\\.|[^"\\])*"|`[^`]*`/g;
const PACKAGE = /^package\s+([\w.]+)/;
const IMPORT_DATA = /^import\s+data\b/;
const DATA_REF = /(?:^|[^\w.])data(?!\w)((?:\.\w+)*)/gm;

const withoutStrings = (code: string[]) => code.join('\n').replace(STRING_LITERAL, '""');

type Item =
  | { type: 'statement'; start: number; end: number; code: string[] }
  | { type: 'begin'; line: number; name: string }
  | { type: 'end'; line: number };

/**
 * One line read from `inRaw` (whether it starts inside a raw string): where its comment starts,
 * whether it ends inside a raw string, and its bracket depth change and lowest depth on the way,
 * counting no bracket inside a string or comment.
 */
function readLine(line: string, inRaw: boolean) {
  let inString = false;
  let codeEnd = line.length;
  let delta = 0;
  let lowest = 0;
  for (let k = 0; k < line.length; k++) {
    const c = line[k];
    if (inRaw) {
      if (c === '`') inRaw = false;
      continue;
    }
    if (inString) {
      if (c === '\\') k++;
      else if (c === '"') inString = false;
      continue;
    }
    if (c === '#') {
      codeEnd = k;
      break;
    }
    if (c === '"') inString = true;
    else if (c === '`') inRaw = true;
    else if (c === '{' || c === '[' || c === '(') delta++;
    else if (c === '}' || c === ']' || c === ')') lowest = Math.min(lowest, --delta);
  }
  return { codeEnd, endsInRaw: inRaw, delta, lowest };
}

/** Whether each line starts inside a raw string. */
function startsInRaw(lines: string[]): boolean[] {
  let inRaw = false;
  return lines.map(line => {
    const starts = inRaw;
    inRaw = readLine(line, inRaw).endsInRaw;
    return starts;
  });
}

/**
 * Lines joined after a removal: runs of empty lines outside raw strings become one, the end is
 * trimmed, and a raw string keeps every line as written.
 */
function joinAfterRemoval(lines: string[]): string {
  const inRaw = startsInRaw(lines);
  const blank = (i: number) => lines[i] === '' && !inRaw[i];
  const kept = lines.filter((_, i) => !(blank(i) && i > 0 && blank(i - 1)));
  return `${kept.join('\n').replace(/\s+$/, '')}\n`;
}

/**
 * Splits Rego into top-level statements by bracket depth, ignoring brackets inside strings
 * and comments. Returns null when the brackets don't balance. A line that starts inside a raw
 * string is kept as written, blank or not; other lines are trimmed and blank ones dropped.
 */
function scan(lines: string[]): Item[] | null {
  const items: Item[] = [];
  let depth = 0;
  let inRaw = false;
  let current: Extract<Item, { type: 'statement' }> | null = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    const atTop = depth === 0 && !inRaw;

    if (atTop && (!trimmed || trimmed.startsWith('#'))) {
      const begin = trimmed.match(BEGIN_MARKER);
      if (begin) {
        items.push({ type: 'begin', line: i, name: begin[1].trim() });
        current = null;
      } else if (END_MARKER.test(trimmed)) {
        items.push({ type: 'end', line: i });
        current = null;
      }
      continue;
    }

    if (atTop) {
      const lastCode = current?.code[current.code.length - 1] ?? '';
      const continues =
        current !== null &&
        !CLOSED_STATEMENT.test(current.code[0] ?? '') &&
        (endsOpen(lastCode) || CONTINUING_START.test(trimmed));
      if (!continues) {
        current = { type: 'statement', start: i, end: i, code: [] };
        items.push(current);
      }
    }

    const startedInRaw = inRaw;
    const read = readLine(line, inRaw);
    if (depth + read.lowest < 0) return null;
    depth += read.delta;
    inRaw = read.endsInRaw;
    if (current) {
      current.end = i;
      let code = line.slice(0, read.codeEnd);
      if (!startedInRaw) code = code.trimStart();
      if (!inRaw) code = code.trimEnd();
      if (code || startedInRaw) current.code.push(code);
    }
  }
  return depth === 0 && !inRaw ? items : null;
}

/**
 * Whether a code line's last token leaves the statement open, such as `if`, `not`, `in` or an
 * infix operator; a keyword after a dot, as in `input.flags.contains`, is a field name.
 */
function endsOpen(code: string): boolean {
  const tokens = tokenize(code);
  if (!tokens) return OPEN_ENDING.test(code);
  const last = tokens[tokens.length - 1]?.text ?? '';
  const field = /^\w/.test(last) && tokens[tokens.length - 2]?.text === '.';
  return ENDS_CONTINUATION.has(last) && !field;
}

/**
 * The statement as a rule, null for one that defines no rule, or `unparsed` for a head that
 * is not a rule name.
 */
function toRule(statement: Extract<Item, { type: 'statement' }>): PolicyRule | null | 'unparsed' {
  const first = statement.code[0] ?? '';
  if (CLOSED_STATEMENT.test(first) || DEFAULT_ALLOW.test(first)) return null;
  const head = first.match(/^(default\s+)?[A-Za-z_][\w.]*(\([^)]*\))?/)?.[0];
  if (!head) return 'unparsed';
  const name = head.replace(/^default\s+/, '').replace(/\(.*$/, '');
  if (REGO_KEYWORD.test(name.split('.')[0])) return 'unparsed';
  const kind: RuleKind = name === 'allow' ? 'allow' : name === DENY_REASON ? 'deny' : 'helper';
  const oneLine = oneLineCode(statement.code);
  return {
    head,
    kind,
    startLine: statement.start + 1,
    endLine: statement.end + 1,
    summary: oneLine.length > SUMMARY_LENGTH ? `${oneLine.slice(0, SUMMARY_LENGTH - 1)}…` : oneLine,
    code: statement.code,
  };
}

/**
 * Lists a policy's rules, grouped by where they came from: the rules written in the editor,
 * then one group per inserted template, in the order they appear.
 */
export function parsePolicyRules(rego: string): ParsedPolicy {
  const lines = rego.split('\n');
  const items = scan(lines);
  if (!items) return { ok: false };

  let defaultDecision: PolicyDecision | null = null;
  const editor: RuleGroup = {
    source: { kind: 'editor' },
    startLine: 1,
    endLine: lines.length,
    rules: [],
  };
  const templates: RuleGroup[] = [];
  let open: RuleGroup | null = null;

  for (const item of items) {
    if (item.type === 'begin') {
      open = {
        source: { kind: 'template', name: item.name },
        startLine: item.line + 1,
        endLine: item.line + 1,
        rules: [],
      };
      templates.push(open);
    } else if (item.type === 'end') {
      if (open) open.endLine = item.line + 1;
      open = null;
    } else {
      const match = (item.code[0] ?? '').match(DEFAULT_ALLOW);
      if (match) defaultDecision = match[1] === 'true' ? 'allow' : 'deny';
      const rule = toRule(item);
      if (rule === 'unparsed') return { ok: false };
      if (!rule) continue;
      if (open) {
        open.rules.push(rule);
        open.endLine = rule.endLine;
      } else {
        editor.rules.push(rule);
      }
    }
  }
  return {
    ok: true,
    defaultDecision,
    groups: editor.rules.length > 0 ? [editor, ...templates] : templates,
    readsPackageDocument: readsPackageDocument(
      items.flatMap(item => (item.type === 'statement' ? [item.code] : []))
    ),
  };
}

/**
 * Whether a statement imports a `data` path, or reads `data`, the package or one of its parents
 * without naming a rule after it, such as `data.<package>["name"]` or `doc := data.<package>`.
 */
function readsPackageDocument(statements: string[][]): boolean {
  const packageLine = statements.find(code => PACKAGE.test(code[0] ?? ''))?.[0] ?? '';
  const packagePath = packageLine.match(PACKAGE)?.[1].split('.') ?? [];
  return statements.some(code => {
    if (IMPORT_DATA.test(code[0] ?? '')) return true;
    return Array.from(withoutStrings(code).matchAll(DATA_REF)).some(match => {
      const path = match[1].split('.').filter(Boolean);
      return path.length <= packagePath.length && path.every((s, i) => s === packagePath[i]);
    });
  });
}

/** Removes a group's lines, from its `# Inserted from template` line to its last line. */
export function removeRuleGroup(rego: string, group: RuleGroup): string {
  const lines = rego.split('\n');
  lines.splice(group.startLine - 1, group.endLine - group.startLine + 1);
  return joinAfterRemoval(lines);
}

/**
 * Turns the top-level `default allow := true` (or `= true`) into `false`, keeping the operator,
 * and drops an "Allow all traffic by default" comment on the line above it.
 */
export function setDefaultDeny(rego: string): string {
  const lines = rego.split('\n');
  const statement = scan(lines)?.find(
    (item): item is Extract<Item, { type: 'statement' }> =>
      item.type === 'statement' && DEFAULT_ALLOW.exec(item.code[0] ?? '')?.[1] === 'true'
  );
  if (!statement) return rego;
  lines[statement.start] = lines[statement.start].replace(DEFAULT_ALLOW_TRUE, '$1false');
  if (statement.start > 0 && ALLOW_ALL_COMMENT.test(lines[statement.start - 1])) {
    lines.splice(statement.start - 1, 1);
  }
  return lines.join('\n');
}

/** A rule's name without `default` or a function's arguments, such as `allow` or `jwt_claim_values`. */
export function ruleName(rule: PolicyRule): string {
  return rule.head.replace(/^default\s+/, '').replace(/\(.*$/, '');
}

const allRules = (parsed: ParsedPolicy) => (parsed.ok ? parsed.groups.flatMap(g => g.rules) : []);

const sameCode = (a: PolicyRule, b: PolicyRule) => a.code.join('\n') === b.code.join('\n');

const referencePattern = (name: string) => {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(^|[^\\w.])(data(\\.\\w+)*\\.)?${escaped}\\b`, 'm');
};

/** The name other rules read a rule by: the first segment of a dotted head such as `blocked.ip`. */
const readName = (rule: PolicyRule) => ruleName(rule).split('.')[0];

/** The gateway caller rule: a set of reasons that refuses the caller, which `allow` never reads. */
const CALLER_RULE = 'caller_deny';

/** The rules a policy of this type decides on: `allow`, and on a Gateway policy the caller rule. */
const decidingRules = (policyType: PolicyType) =>
  policyType === 'gateway' ? ['allow', CALLER_RULE] : ['allow'];

/**
 * The rule names the `roots` read, directly or through other rules, walking every rule the
 * predicate doesn't exclude. `deny_reason` is never a starting point: the gateway decides on
 * `allow` and the caller rule, and reads `deny_reason` only as text. Text inside strings is not
 * a reference.
 */
function reachableFrom(
  rules: PolicyRule[],
  excluded: (rule: PolicyRule) => boolean,
  roots: string[]
): { reached: Set<string>; readers: PolicyRule[] } {
  const patterns = new Map(
    Array.from(new Set(rules.map(readName)), name => [name, referencePattern(name)])
  );
  const reached = new Set<string>();
  const queue = rules.filter(r => roots.includes(readName(r)) && !excluded(r));
  const visited = new Set(queue);
  while (queue.length > 0) {
    const text = withoutStrings(queue.pop()!.code);
    patterns.forEach((pattern, name) => {
      if (reached.has(name) || !pattern.test(text)) return;
      reached.add(name);
      rules
        .filter(r => readName(r) === name && !excluded(r) && !visited.has(r))
        .forEach(r => {
          visited.add(r);
          queue.push(r);
        });
    });
  }
  return { reached, readers: Array.from(visited) };
}

/**
 * Why a rule or group can't be removed: the rule that reads it, the whole-document read, or an
 * allow definition that is not a plain allow.
 */
export type RuleUse =
  | { kind: 'reader'; name: string; line: number }
  | { kind: 'document' }
  | { kind: 'unnamed' }
  | { kind: 'sets-allow' };

const setsAllow = (rule: PolicyRule) => readName(rule) === 'allow' && !isPlainAllow(rule);

/**
 * The first rule, by line, among `readers` that reads one of `names` and defines none of them;
 * a reason without a reader when none is found, so a name a deciding rule reaches is always refused.
 */
function firstReader(readers: PolicyRule[], names: Set<string>): RuleUse {
  const reader = readers
    .filter(r => !names.has(readName(r)))
    .filter(r => Array.from(names).some(n => referencePattern(n).test(withoutStrings(r.code))))
    .sort((a, b) => a.startLine - b.startLine)[0];
  return reader
    ? { kind: 'reader', name: ruleName(reader), line: reader.startLine }
    : { kind: 'unnamed' };
}

/**
 * Why removing a rule would change what `allow` or, on a Gateway policy, the caller rule
 * decides, or null when it wouldn't: either reads its name, directly or through other rules, from
 * outside the rule (the reason names the first rule, by line, that reads it), the Rego reads its
 * package as a whole document, or the rule defines `allow` without being a plain allow. Removing
 * a plain `allow` or a Gateway policy's `caller_deny` rule, or a rule with an
 * identical definition left from the same template added twice, is always allowed; one of
 * several different definitions is in use.
 */
export function ruleUse(
  parsed: ParsedPolicy,
  policyType: PolicyType,
  rule: PolicyRule
): RuleUse | null {
  const name = ruleName(rule);
  const roots = decidingRules(policyType);
  if (
    !parsed.ok ||
    (name === 'allow' && isPlainAllow(rule)) ||
    (name !== 'allow' && roots.includes(name))
  ) {
    return null;
  }
  const rules = allRules(parsed);
  const self = (r: PolicyRule) => r.startLine === rule.startLine;
  if (rules.some(r => !self(r) && ruleName(r) === name && sameCode(r, rule))) return null;
  if (setsAllow(rule)) return { kind: 'sets-allow' };
  if (parsed.readsPackageDocument) return { kind: 'document' };
  const { reached, readers } = reachableFrom(rules, self, roots);
  return reached.has(readName(rule)) ? firstReader(readers, new Set([readName(rule)])) : null;
}

/**
 * Why removing a template group would change what `allow` or, on a Gateway policy, the caller
 * rule decides, or null when it wouldn't: either reads a name the group defines through rules
 * outside the group, or the Rego reads its
 * package as a whole document, and some definition of that name in the group has no identical
 * copy outside it; or the group defines `allow` without a plain allow and no identical copy.
 */
export function groupUse(
  parsed: ParsedPolicy,
  policyType: PolicyType,
  group: RuleGroup
): RuleUse | null {
  if (!parsed.ok) return null;
  const rules = allRules(parsed);
  const roots = decidingRules(policyType);
  const inGroup = (r: PolicyRule) => r.startLine >= group.startLine && r.endLine <= group.endLine;
  const outside = rules.filter(r => !inGroup(r));
  const copied = (rule: PolicyRule) =>
    outside.some(r => ruleName(r) === ruleName(rule) && sameCode(r, rule));
  if (group.rules.some(r => setsAllow(r) && !copied(r))) return { kind: 'sets-allow' };
  const { reached, readers } = reachableFrom(rules, inGroup, roots);
  const used = group.rules.filter(
    rule =>
      !roots.includes(ruleName(rule)) &&
      (parsed.readsPackageDocument || reached.has(readName(rule))) &&
      !copied(rule)
  );
  if (used.length === 0) return null;
  if (parsed.readsPackageDocument) return { kind: 'document' };
  return firstReader(readers, new Set(used.map(readName)));
}

const PLAIN_ALLOW_REST = /^(?::?=\s*true\b)?\s*(if\b|\{|$)/;

/** The code after a plain allow's head and value, or null when the rule is not a plain allow. */
function plainAllowBody(rule: PolicyRule, separator = ' '): string | null {
  if (rule.head !== 'allow' || /\belse\b/.test(withoutStrings(rule.code))) return null;
  const rest = rule.code.join(separator).slice('allow'.length).trim();
  const match = rest.match(PLAIN_ALLOW_REST);
  if (!match) return null;
  return rest.slice(match[0].length - (match[1] === '{' ? 1 : 0)).trim();
}

/**
 * Whether the rule is `allow` with no arguments, dot, `[ ]` or `contains`, with no value or
 * `= true` / `:= true`, followed by `if`, `{` or nothing, and no `else` outside strings.
 */
export function isPlainAllow(rule: PolicyRule): boolean {
  return plainAllowBody(rule) !== null;
}

/** Whether the rule is a plain allow whose body is empty or exactly `true`. */
export function isUnconditionalAllow(rule: PolicyRule): boolean {
  const body = plainAllowBody(rule);
  if (body === null) return false;
  const inner = /^\{[\s\S]*\}$/.test(body) ? body.slice(1, -1).trim() : body;
  const statement = inner.replace(/;\s*$/, '').trim();
  return statement === '' || statement === 'true';
}

type Token = { text: string; start: number; end: number };

const TOKEN = new RegExp(
  `\\n|[ \\t\\r]+|${STRING_LITERAL.source}|[A-Za-z_]\\w*|\\d+(?:\\.\\d+)?(?:[eE][+-]?\\d+)?|:=|==|!=|<=|>=|[{}[\\]();,.|&+\\-*/%<>=:]`,
  'y'
);
const OPENERS = ['{', '[', '('];
const CLOSERS = ['}', ']', ')'];
const INFIX = [':=', '==', '!=', '<=', '>=', '=', '<', '>', '+', '-', '*', '/', '%', '|', '&'];
const JOINERS = [...INFIX, ',', '.', ':', ';', 'with', 'as', 'else', 'in', 'if', 'contains'];
const STARTS_CONTINUATION = new Set([...JOINERS, ...CLOSERS]);
const ENDS_CONTINUATION = new Set([...JOINERS, ...OPENERS, 'not', 'some', 'every']);
const STARTS_CONDITION_CONTINUATION = new Set([...STARTS_CONTINUATION, '[', '(']);

/** Rego's tokens and newlines, or null for an unknown character or a string over lines. */
function tokenize(src: string): Token[] | null {
  const tokens: Token[] = [];
  TOKEN.lastIndex = 0;
  while (TOKEN.lastIndex < src.length) {
    const start = TOKEN.lastIndex;
    const match = TOKEN.exec(src);
    if (!match) return null;
    const text = match[0];
    if (text.trim() === '' && text !== '\n') continue;
    if (text.length > 1 && text.includes('\n')) return null;
    tokens.push({ text, start, end: TOKEN.lastIndex });
  }
  return tokens;
}

const depthChange = (token: Token) =>
  OPENERS.includes(token.text) ? 1 : CLOSERS.includes(token.text) ? -1 : 0;

/**
 * A condition on one line: a newline between two parts of it is a space, or `; ` where it
 * separates expressions. With `joinTopLevel`, a newline outside brackets is always a space.
 */
function flatten(src: string, tokens: Token[], joinTopLevel = false): string {
  let depth = 0;
  return tokens
    .map((token, i) => {
      const depthBefore = depth;
      depth += depthChange(token);
      if (i === 0) return token.text;
      const prev = tokens[i - 1];
      const gap = src.slice(prev.end, token.start);
      if (!gap) return token.text;
      if (!gap.includes('\n') || (joinTopLevel && depthBefore === 0)) return ` ${token.text}`;
      if (prev.text === '(' || prev.text === '[' || token.text === ')' || token.text === ']') {
        return token.text;
      }
      const continues = ENDS_CONTINUATION.has(prev.text) || STARTS_CONTINUATION.has(token.text);
      return `${continues ? ' ' : '; '}${token.text}`;
    })
    .join('');
}

/**
 * A statement on one line, with `; ` where a newline separates expressions inside brackets;
 * the scanner joins top-level lines only when they continue the statement.
 */
function oneLineCode(code: string[]): string {
  const src = code.join('\n');
  const tokens = tokenize(src);
  if (!tokens) return src.replace(/\s+/g, ' ');
  return flatten(
    src,
    tokens.filter(t => t.text !== '\n'),
    true
  );
}

/**
 * A plain, conditional allow rule's top-level conditions, each on one line, or null when the
 * rule is not a plain allow, has no conditions, or can't be split without changing what it says.
 */
export function splitConditions(rule: PolicyRule): string[] | null {
  const src = plainAllowBody(rule, '\n');
  if (src === null || isUnconditionalAllow(rule)) return null;
  let tokens = tokenize(src);
  if (!tokens) return null;
  while (tokens[0]?.text === '\n') tokens = tokens.slice(1);
  if (tokens[0]?.text === '{') {
    let depth = 0;
    const close = tokens.findIndex(t => (depth += depthChange(t)) === 0);
    if (close !== tokens.length - 1) return null;
    tokens = tokens.slice(1, -1);
  }

  const segments: Token[][] = [[]];
  let depth = 0;
  for (const token of tokens) {
    depth += depthChange(token);
    if (depth < 0) return null;
    if (depth === 0 && (token.text === ';' || token.text === '\n')) segments.push([]);
    else if (token.text !== '\n') segments[segments.length - 1].push(token);
  }
  const conditions = segments.filter(s => s.length > 0);
  if (depth !== 0 || conditions.length === 0) return null;
  const continues = (s: Token[]) =>
    STARTS_CONDITION_CONTINUATION.has(s[0].text) || ENDS_CONTINUATION.has(s[s.length - 1].text);
  if (conditions.some(continues)) return null;
  return conditions.map(s => flatten(src, s));
}

export type DecisionSummary =
  | { kind: 'unsummarised' }
  | { kind: 'allows-all'; reason: 'default' | 'unconditional' }
  | { kind: 'any-allow'; allowRules: number; hasDefault: boolean }
  | { kind: 'denies-all'; hasDefault: boolean };

/**
 * What the policy decides, from the parse alone, or null when there is nothing to summarise:
 * the Rego doesn't parse, is empty, or has no rules (`defaultDecision` then says what applies).
 */
export function summarizeDecision(parsed: ParsedPolicy): DecisionSummary | null {
  const rules = allRules(parsed);
  if (!parsed.ok || rules.length === 0) return null;
  const allows = rules.filter(r => readName(r) === 'allow');
  if (!allows.every(isPlainAllow)) return { kind: 'unsummarised' };
  if (parsed.defaultDecision === 'allow') return { kind: 'allows-all', reason: 'default' };
  if (allows.some(isUnconditionalAllow)) return { kind: 'allows-all', reason: 'unconditional' };
  const hasDefault = parsed.defaultDecision !== null;
  return allows.length > 0
    ? { kind: 'any-allow', allowRules: allows.length, hasDefault }
    : { kind: 'denies-all', hasDefault };
}

export type RuleRole =
  | 'allow'
  | 'sets-allow'
  | 'deny-reason'
  | 'used-by-allow'
  | 'not-used-by-allow'
  | 'caller-rule'
  | 'used-by-caller-rule';

/**
 * Each rule's part in the decision: a plain allow rule, another definition of `allow`, a deny
 * reason, whether `allow` reads it, directly or through other rules, and on a Gateway policy the
 * gateway caller rule and the rules only it reads. Every rule is used while the Rego reads its
 * package as a whole document or doesn't parse.
 */
export function ruleRoles(
  parsed: ParsedPolicy,
  policyType: PolicyType
): (rule: PolicyRule) => RuleRole {
  const document = !parsed.ok || parsed.readsPackageDocument;
  const rules = allRules(parsed);
  const byAllow = reachableFrom(rules, () => false, ['allow']).reached;
  const gateway = decidingRules(policyType).includes(CALLER_RULE);
  const byCallerRule = gateway
    ? reachableFrom(rules, () => false, [CALLER_RULE]).reached
    : new Set<string>();
  return rule => {
    const name = readName(rule);
    if (name === 'allow') return isPlainAllow(rule) ? 'allow' : 'sets-allow';
    if (rule.kind === 'deny') return 'deny-reason';
    if (gateway && name === CALLER_RULE) return 'caller-rule';
    if (document || byAllow.has(name)) return 'used-by-allow';
    return byCallerRule.has(name) ? 'used-by-caller-rule' : 'not-used-by-allow';
  };
}

/** Removes one rule's lines, with the comment lines directly above it. */
export function removeRule(rego: string, rule: PolicyRule): string {
  const lines = rego.split('\n');
  const inRaw = startsInRaw(lines);
  let start = rule.startLine - 1;
  while (
    start > 0 &&
    /^\s*#/.test(lines[start - 1]) &&
    !inRaw[start - 1] &&
    !isTemplateMarker(lines[start - 1])
  ) {
    start--;
  }
  lines.splice(start, rule.endLine - start);
  return joinAfterRemoval(lines);
}
