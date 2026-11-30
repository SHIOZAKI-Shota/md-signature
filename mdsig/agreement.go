package mdsig

import (
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// --- require (SPEC 5.8)

const (
	OrderPending = "pending"
	OrderGuide   = "guide"
	OrderStrict  = "strict"
)

type RequirementAttributes struct {
	Role         string
	UserVerified bool
	MemberOf     string
	Pubkey       string
}

type Requirement struct {
	Method     string
	Signer     string
	Pattern    bool
	Attributes RequirementAttributes
	DeclaredBy int
	Step       int
	// m of "step any=m"; 0 when every line of the step is needed
	Any int
	// 1-based line of the require value
	Line int
}

func (r Requirement) String() string {
	parts := []string{r.Method + ":" + r.Signer}
	a := r.Attributes
	if a.Role != "" {
		parts = append(parts, "role="+a.Role)
	}
	if a.UserVerified {
		parts = append(parts, "user_verified")
	}
	if a.MemberOf != "" {
		parts = append(parts, "member_of="+a.MemberOf)
	}
	if a.Pubkey != "" {
		parts = append(parts, "pubkey="+a.Pubkey)
	}
	return strings.Join(parts, " ")
}

type RequireStep struct {
	Step  int
	Any   int
	Lines []Requirement
}

type RequireSpec struct {
	Order string
	Steps []RequireStep
}

type ParsedRequire struct {
	Spec         RequireSpec
	Requirements []Requirement
	// the declaring block is malformed
	Errors []string
	// unknown attributes or methods: the block stays valid, the agreement is "unsupported"
	Unsupported []string
	// SPEC 5.8.10: over the interoperability limits; the agreement is "undetermined"
	OverLimit string
	// advice for older syntax; never changes a verdict
	Hints []string
}

var (
	reqAttrs      = map[string]string{"role": listAttrValue, "user_verified": listAttrFlag, "member_of": listAttrValue, "pubkey": listAttrValue}
	methodRe      = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	countRe       = regexp.MustCompile(`^[1-9][0-9]{0,3}$`)
	legacyOrderRe = regexp.MustCompile(`^order (pending|guide|strict)$`)
	legacyStepRe  = regexp.MustCompile(`^step [1-9][0-9]*(?: any ([1-9][0-9]*))?$`)
	rosterURLRe   = regexp.MustCompile(`^https://([^/?#@:]*)(?::([0-9]*))?([/?][^#]*)?$`)
)

type rosterRef struct {
	https  bool
	url    string
	host   string
	domain string
}

// SPEC 5.8.8: https URL without userinfo, fragment, or a port other than 443; the host is an ldh-domain
func parseRosterRef(v string) (rosterRef, bool) {
	if d, ok := strings.CutPrefix(v, "dns:"); ok {
		return rosterRef{domain: d}, isLdhDomain(d)
	}
	m := rosterURLRe.FindStringSubmatchIndex(v)
	if m == nil {
		return rosterRef{}, false
	}
	host := v[m[2]:m[3]]
	if !isLdhDomain(host) {
		return rosterRef{}, false
	}
	if m[4] >= 0 && v[m[4]:m[5]] != "443" {
		return rosterRef{}, false
	}
	return rosterRef{https: true, url: v, host: host}, true
}

func checkPattern(method, signer string) string {
	if signer == "*" {
		if method == "tofu" {
			return "tofu has no patterns"
		}
		return ""
	}
	if method == "dns" && strings.HasPrefix(signer, "*.") && isLdhDomain(signer[2:]) {
		return ""
	}
	if (method == "directory" || method == "pgp") && strings.HasPrefix(signer, "*@") && isLdhDomain(signer[2:]) {
		return ""
	}
	return fmt.Sprintf("%q is not one of the patterns dns:*, dns:*.<domain>, directory:*, directory:*@<domain>, pgp:*, pgp:*@<domain>, git-hosting:*", method+":"+signer)
}

// --- parsing (SPEC 5.8.1); same steps as parseRequire in agreement.ts

type requireParser struct {
	p          *ParsedRequire
	declaredBy int
	steps      []*RequireStep
	implicit   *RequireStep // requirement lines before any "step" line
}

func (q *requireParser) errf(format string, a ...any) {
	q.p.Errors = append(q.p.Errors, fmt.Sprintf(format, a...))
}

func (q *requireParser) hint(lineNo int, format string, a ...any) {
	q.p.Hints = append(q.p.Hints, fmt.Sprintf("require line %d: ", lineNo)+fmt.Sprintf(format, a...))
}

func (q *requireParser) unknownAttribute(lineNo int, name string) {
	q.p.Unsupported = append(q.p.Unsupported, fmt.Sprintf("require line %d: unknown attribute %q", lineNo, name))
}

func ParseRequire(value string, declaredBy int) *ParsedRequire {
	q := &requireParser{p: &ParsedRequire{Spec: RequireSpec{Order: OrderPending}}, declaredBy: declaredBy}
	raws := strings.Split(value, "\n")
	for i, raw := range raws {
		q.parseLine(i+1, raw)
	}
	if q.implicit != nil {
		q.steps = append(q.steps, q.implicit)
	}
	q.checkSteps()
	p := q.p
	switch {
	case len(raws) > maxRequireLines:
		p.OverLimit = fmt.Sprintf("require has %d lines (verifiers need to support only %d)", len(raws), maxRequireLines)
	case len(q.steps) > maxRequireSteps:
		p.OverLimit = fmt.Sprintf("require has %d steps (verifiers need to support only %d)", len(q.steps), maxRequireSteps)
	}
	p.Spec.Steps = make([]RequireStep, len(q.steps))
	p.Requirements = []Requirement{}
	for i, s := range q.steps {
		p.Spec.Steps[i] = *s
		p.Requirements = append(p.Requirements, s.Lines...)
	}
	return p
}

func (q *requireParser) parseLine(lineNo int, raw string) {
	text := strings.TrimLeft(raw, " ")
	if strings.Contains(raw, "\t") {
		q.hint(lineNo, "tabs are not allowed; indent with spaces")
	}
	switch word, _, _ := strings.Cut(text, " "); word {
	case "order":
		q.parseOrderLine(lineNo, raw, text)
	case "step":
		q.parseStepLine(lineNo, raw, text)
	default:
		q.parseRequirementLine(lineNo, raw)
	}
}

func (q *requireParser) parseOrderLine(lineNo int, raw, text string) {
	if legacyOrderRe.MatchString(text) {
		q.hint(lineNo, "write \"order mode=%s\" (format 0.1)", text[6:])
	}
	if lineNo != 1 {
		q.errf("require line %d: \"order\" must be the first line", lineNo)
		return
	}
	l, e := parseListLine(raw, map[string]string{"mode": listAttrValue})
	if l == nil {
		q.errf("require line %d: %s", lineNo, e)
		return
	}
	if len(l.unknown) > 0 {
		q.unknownAttribute(lineNo, l.unknown[0])
		return
	}
	mode, _ := l.get("mode")
	if mode.value != OrderPending && mode.value != OrderGuide && mode.value != OrderStrict {
		q.errf("require line %d: expected \"order mode=pending|guide|strict\"", lineNo)
		return
	}
	q.p.Spec.Order = mode.value
}

func (q *requireParser) parseStepLine(lineNo int, raw, text string) {
	if m := legacyStepRe.FindStringSubmatch(text); m != nil {
		anyPart := ""
		if m[1] != "" {
			anyPart = " any=" + m[1]
		}
		q.hint(lineNo, "write \"step%s\"; steps are numbered by their position (format 0.1)", anyPart)
	}
	if q.implicit != nil {
		q.errf("require line %d: a requirement line cannot come before the first \"step\" line", lineNo)
		return
	}
	l, e := parseListLine(raw, map[string]string{"any": listAttrValue})
	if l == nil {
		q.errf("require line %d: %s", lineNo, e)
		return
	}
	if len(l.unknown) > 0 {
		q.unknownAttribute(lineNo, l.unknown[0])
		return
	}
	n := 0
	if a, ok := l.get("any"); ok {
		if !countRe.MatchString(a.value) {
			q.errf("require line %d: any= needs a count from 1 to 9999", lineNo)
			return
		}
		n, _ = strconv.Atoi(a.value)
	}
	q.steps = append(q.steps, &RequireStep{Step: len(q.steps) + 1, Any: n})
}

func (q *requireParser) parseRequirementLine(lineNo int, raw string) {
	l, e := parseListLine(raw, reqAttrs)
	if l == nil {
		q.errf("require line %d: %s", lineNo, e)
		return
	}
	// a line that parses opens the implicit step even when it is rejected below, so a later "step" line is an error
	target := q.implicit
	if len(q.steps) > 0 {
		target = q.steps[len(q.steps)-1]
	} else if target == nil {
		q.implicit = &RequireStep{Step: 1}
		target = q.implicit
	}
	method, signer := "", ""
	if c := strings.IndexByte(l.target, ':'); c > 0 {
		method, signer = l.target[:c], l.target[c+1:]
	}
	if !methodRe.MatchString(method) || signer == "" {
		q.errf("require line %d: expected \"<method>:<signer> [attribute ...]\", got %s", lineNo, jsonString(raw))
		return
	}
	if method == "tsa" {
		q.errf("require line %d: a tsa block cannot be required", lineNo)
		return
	}
	if len(l.unknown) > 0 {
		if len(l.unknown) == 1 && len(l.attrs) == 1 && isRole(l.unknown[0]) {
			q.hint(lineNo, "write the role as \"role=%s\" (format 0.1)", l.unknown[0])
		}
		q.unknownAttribute(lineNo, l.unknown[0])
		return
	}
	if !requireMethods[method] {
		q.p.Unsupported = append(q.p.Unsupported, fmt.Sprintf("require line %d: unknown method %q", lineNo, method))
		return
	}
	pattern := strings.Contains(signer, "*")
	var se string
	if pattern {
		se = checkPattern(method, signer)
	} else {
		se = CheckSignerID(method, signer)
	}
	if se != "" {
		q.errf("require line %d: %s", lineNo, se)
		return
	}
	attrs, ae := requirementAttributes(method, l)
	if ae != "" {
		q.errf("require line %d: %s", lineNo, ae)
		return
	}
	target.Lines = append(target.Lines, Requirement{Method: method, Signer: signer, Pattern: pattern, Attributes: attrs, DeclaredBy: q.declaredBy, Step: target.Step, Any: target.Any, Line: lineNo})
}

func requirementAttributes(method string, l *listLine) (RequirementAttributes, string) {
	var attrs RequirementAttributes
	if role, ok := l.get("role"); ok {
		if !isRole(role.value) {
			return attrs, roleRule
		}
		attrs.Role = role.value
	}
	if pk, ok := l.get("pubkey"); ok {
		if method != "tofu" {
			return attrs, "pubkey= is only allowed on tofu lines"
		}
		if kt, _, ok := decodeKeyValue(pk.value); !ok || (kt != "ed25519" && kt != "es256") {
			return attrs, "pubkey= must be ed25519:<base64> or es256:<base64>"
		}
		attrs.Pubkey = pk.value
	}
	if _, ok := l.get("user_verified"); ok {
		if !userVerifiedMethod[method] {
			return attrs, "user_verified is only allowed on dns, directory, and tofu lines"
		}
		// SPEC 5.8.2: anyone can make a tofu key, so the key has to be pinned
		if method == "tofu" && attrs.Pubkey == "" {
			return attrs, "user_verified on a tofu line needs pubkey="
		}
		attrs.UserVerified = true
	}
	if mo, ok := l.get("member_of"); ok {
		if method == "tofu" {
			return attrs, "member_of is not allowed on tofu lines"
		}
		if _, ok := parseRosterRef(mo.value); !ok {
			return attrs, "member_of must be an https URL (no userinfo, fragment, or port other than 443) or dns:<domain>"
		}
		attrs.MemberOf = mo.value
	}
	return attrs, ""
}

func (q *requireParser) checkSteps() {
	p := q.p
	if len(q.steps) == 0 && len(p.Errors) == 0 && len(p.Unsupported) == 0 {
		p.Errors = append(p.Errors, "require: no requirement lines")
	}
	for _, s := range q.steps {
		if len(s.Lines) == 0 {
			if len(p.Unsupported) == 0 {
				q.errf("require: step %d has no requirement", s.Step)
			}
			continue
		}
		hasPattern := false
		named := map[string]bool{}
		for _, l := range s.Lines {
			hasPattern = hasPattern || l.Pattern
			named[l.Method+":"+l.Signer] = true
		}
		// SPEC 5.8.1 rule 6: m distinct signers must be possible
		if s.Any != 0 && !hasPattern && s.Any > len(named) {
			q.errf("require: step %d asks for any=%d of %d different signers", s.Step, s.Any, len(named))
		}
		if s.Any == 0 {
			// SPEC 5.8.1 rule 7: one signer counts once per step, so two lines only it can fill can never both be met
			seen := map[string]bool{}
			for _, l := range s.Lines {
				if l.Pattern {
					continue
				}
				id := l.Method + ":" + l.Signer
				if seen[id] {
					q.errf("require: %s appears twice in step %d, which has no any=", id, s.Step)
				}
				seen[id] = true
			}
		}
	}
	// SPEC 5.8.6: anyone can append a block, so under strict a pattern line would let a stranger cause a violation
	if p.Spec.Order == OrderStrict && slices.ContainsFunc(q.steps, func(s *RequireStep) bool {
		return slices.ContainsFunc(s.Lines, func(l Requirement) bool { return l.Pattern })
	}) {
		p.Errors = append(p.Errors, "require: order mode=strict cannot be used with pattern lines")
	}
}

// --- evaluation

const (
	MembershipMember      = "member"
	MembershipNotMember   = "not-member"
	MembershipUnavailable = "unavailable"
)

type membershipOracle func(roster, id string) string

type agreementBlock struct {
	Index  int
	Status string
	Code   string
	Fields map[string]string
	// WebAuthn UP and UV flags both set (SPEC 5.8)
	UserVerified bool
}

const (
	RejectEarly             = "early"
	RejectBlocked           = "blocked"
	RejectNotMember         = "not-member"
	RejectRosterUnavailable = "roster-unavailable"
	RejectNotUserVerified   = "not-user-verified"
	RejectKeyMismatch       = "key-mismatch"
	RejectSelf              = "self"
	RejectScoped            = "scoped"
	RejectUnresolved        = "unresolved"
	RejectNotValid          = "not-valid"
)

type Rejection struct {
	Index int
	// not a block code (SPEC 5.8.9)
	Reason string
}

type MissingRequirement struct {
	Requirement
	Need int
	// the first step of this declaration that is not complete, when it holds this one back; 0 when none
	BlockedBy int
	Rejected  []Rejection
}

type OrderViolation struct {
	DeclaredBy int
	Step       int
	Line       int
	Index      int
	Method     string
	Signer     string
	Order      string
}

type Satisfaction struct {
	DeclaredBy, Step, Line, Index int
}

type LaterStep struct {
	Step  int
	Need  int
	Lines []Requirement
}

type NextStep struct {
	DeclaredBy int
	Step       int
	Need       int
	Candidates []Requirement
	Later      []LaterStep
}

type StepLine struct {
	Line   int
	Blocks []int
}

type DeclarationStep struct {
	Step      int
	Any       int
	Need      int
	Count     int
	Complete  bool
	BlockedBy int
	Lines     []StepLine
}

type Declaration struct {
	DeclaredBy int
	Order      string
	Status     string
	Detail     string
	Steps      []DeclarationStep
}

const (
	AgreementNone         = "none"
	AgreementComplete     = "complete"
	AgreementPending      = "pending"
	AgreementViolated     = "violated"
	AgreementUndetermined = "undetermined"
	AgreementUnsupported  = "unsupported"
)

type Agreement struct {
	Status       string
	Required     []Requirement
	Missing      []MissingRequirement
	Violations   []OrderViolation
	Next         []NextStep
	Satisfied    []Satisfaction
	Declarations []Declaration
}

func emptyAgreement() Agreement {
	return Agreement{Status: AgreementNone, Required: []Requirement{}, Missing: []MissingRequirement{}, Violations: []OrderViolation{},
		Next: []NextStep{}, Satisfied: []Satisfaction{}, Declarations: []Declaration{}}
}

func idOf(f map[string]string) string { return f["method"] + ":" + f["signer"] }

func targetMatches(r Requirement, f map[string]string) bool {
	if f["method"] != r.Method {
		return false
	}
	s := f["signer"]
	if !r.Pattern {
		return s == r.Signer
	}
	if r.Signer == "*" {
		return true
	}
	// SPEC 5.8.3: label boundaries; "*." excludes the domain itself, "*@" excludes subdomains
	if strings.HasPrefix(r.Signer, "*.") {
		return strings.HasSuffix(s, r.Signer[1:])
	}
	if strings.HasPrefix(r.Signer, "*@") {
		i := strings.LastIndexByte(s, '@')
		return i >= 0 && s[i:] == r.Signer[1:]
	}
	return false
}

// first failing attribute, or ""; "role" means the block does not name this line at all
func attributeFailure(r Requirement, b agreementBlock, oracle membershipOracle) string {
	a := r.Attributes
	if a.Role != "" {
		if role, ok := b.Fields["role"]; !ok || role != a.Role {
			return "role"
		}
	}
	if a.Pubkey != "" {
		if pk, ok := b.Fields["pubkey"]; !ok || !sameKeyValue(a.Pubkey, pk) {
			return RejectKeyMismatch
		}
	}
	if a.UserVerified && !(b.Fields["alg"] == "webauthn-es256" && b.UserVerified) {
		return RejectNotUserVerified
	}
	if a.MemberOf != "" {
		switch oracle(a.MemberOf, idOf(b.Fields)) {
		case MembershipNotMember:
			return RejectNotMember
		case MembershipUnavailable:
			return RejectRosterUnavailable
		}
	}
	return ""
}

const infinity = math.MaxInt

type assignment struct {
	signer string
	line   int
	block  int
}

type stepOutcome struct {
	// the completion point k of the step on its own; 0 when it is not complete
	k        int
	assigned []assignment
	size     int
	need     int
	// signers with an edge to a named line (SPEC 5.8.6: guide reports only those)
	namedEdge map[string]bool
}

func lineCap(s RequireStep, l Requirement) int {
	if s.Any != 0 && l.Pattern {
		return infinity
	}
	return 1
}

// SPEC Appendix C assign(): edges signer -> line represented by the earliest qualifying block; augmenting paths in canonical order
func matchStep(step RequireStep, eligible []agreementBlock, qualifies func(agreementBlock, Requirement) bool) stepOutcome {
	lines := step.Lines
	need := step.Any
	if need == 0 {
		need = len(lines)
	}
	var order []string
	rep := map[string][]int{}
	namedEdge := map[string]bool{}
	for _, b := range eligible {
		id := idOf(b.Fields)
		r, ok := rep[id]
		if !ok {
			r = make([]int, len(lines))
			rep[id] = r
			order = append(order, id)
		}
		for j, l := range lines {
			if r[j] == 0 && qualifies(b, l) {
				r[j] = b.Index
				if !l.Pattern {
					namedEdge[id] = true
				}
			}
		}
	}
	assign := func(limit int) map[string]int {
		owner := make([][]string, len(lines))
		lineOf := map[string]int{}
		var augment func(x string, seen map[int]bool) bool
		augment = func(x string, seen map[int]bool) bool {
			r := rep[x]
			for j := range lines {
				if r[j] == 0 || r[j] > limit || seen[j] {
					continue
				}
				seen[j] = true
				if len(owner[j]) < lineCap(step, lines[j]) {
					owner[j] = append(owner[j], x)
					lineOf[x] = j
					return true
				}
				for _, y := range slices.Clone(owner[j]) {
					if augment(y, seen) {
						owner[j] = append(slices.DeleteFunc(slices.Clone(owner[j]), func(z string) bool { return z == y }), x)
						lineOf[x] = j
						return true
					}
				}
			}
			return false
		}
		for _, x := range order {
			if len(lineOf) == need {
				break
			}
			if slices.ContainsFunc(rep[x], func(p int) bool { return p != 0 && p <= limit }) {
				augment(x, map[int]bool{})
			}
		}
		return lineOf
	}
	var positions []int
	for _, b := range eligible {
		if !slices.Contains(positions, b.Index) {
			positions = append(positions, b.Index)
		}
	}
	sort.Ints(positions)
	k := 0
	var final map[string]int
	for _, p := range positions {
		final = assign(p)
		if len(final) == need {
			k = p
			break
		}
	}
	if k == 0 {
		final = assign(infinity)
	}
	assigned := make([]assignment, 0, len(final))
	for signer, j := range final {
		assigned = append(assigned, assignment{signer: signer, line: j, block: rep[signer][j]})
	}
	sort.Slice(assigned, func(a, b int) bool {
		la, lb := lines[assigned[a].line].Line, lines[assigned[b].line].Line
		if la != lb {
			return la < lb
		}
		return assigned[a].block < assigned[b].block
	})
	return stepOutcome{k: k, assigned: assigned, size: len(final), need: need, namedEdge: namedEdge}
}

func isUndeterminedCode(code string) bool { return code == KindNetwork || code == KindOffline }

type declarationResult struct {
	status     string
	missing    []MissingRequirement
	violations []OrderViolation
	satisfied  []Satisfaction
	next       *NextStep
	detail     string
	steps      []DeclarationStep
}

// SPEC 5.8.5, 5.8.6 and Appendix C evaluate(); same steps as evaluateDeclaration in agreement.ts
type declarationEval struct {
	decl            agreementBlock
	spec            RequireSpec
	declID          string
	later           []agreementBlock // blocks after the declaring one, in order
	oracle          membershipOracle
	used            map[int]bool // blocks used by earlier steps of this declaration
	prev            int          // the block that completed the previous step
	firstIncomplete int
	outcomes        []stepOutcome
	causes          []string // why the status is undetermined
	res             declarationResult
}

func evaluateDeclaration(decl agreementBlock, parsed *ParsedRequire, blocks []agreementBlock, oracle membershipOracle) declarationResult {
	e := &declarationEval{decl: decl, spec: parsed.Spec, declID: idOf(decl.Fields), oracle: oracle, used: map[int]bool{}, prev: decl.Index}
	for _, b := range blocks {
		if b.Index > decl.Index {
			e.later = append(e.later, b)
		}
	}
	sort.SliceStable(e.later, func(i, j int) bool { return e.later[i].Index < e.later[j].Index })
	for _, s := range e.spec.Steps {
		e.evaluateStep(s)
	}
	e.decideStatus()
	e.res.next = e.nextStep()
	if e.res.status == AgreementUndetermined {
		e.res.detail = strings.Join(e.causes, "; ")
	}
	return e.res
}

func (e *declarationEval) addCause(c string) {
	if !slices.Contains(e.causes, c) {
		e.causes = append(e.causes, c)
	}
}

func (e *declarationEval) qualifies(b agreementBlock, l Requirement) bool {
	return targetMatches(l, b.Fields) && !(l.Pattern && idOf(b.Fields) == e.declID) && attributeFailure(l, b, e.oracle) == ""
}

// SPEC 5.8.9: the first reason that applies, in this order
func (e *declarationEval) rejectReason(b agreementBlock, l Requirement, usedBefore map[int]bool, start int) string {
	if b.Status == StatusUnresolved {
		return RejectUnresolved
	}
	if b.Status != StatusValid {
		return RejectNotValid
	}
	if _, ok := b.Fields["scope"]; ok {
		return RejectScoped
	}
	if l.Pattern && idOf(b.Fields) == e.declID {
		return RejectSelf
	}
	switch f := attributeFailure(l, b, e.oracle); f {
	case "role":
		return ""
	case "":
	default:
		return f
	}
	if usedBefore[b.Index] {
		return RejectBlocked
	}
	if b.Index <= start {
		return RejectEarly
	}
	return ""
}

func (e *declarationEval) evaluateStep(s RequireStep) {
	start := e.decl.Index
	if e.spec.Order == OrderPending {
		start = e.prev
	}
	var eligible []agreementBlock
	if start != infinity {
		for _, b := range e.later {
			_, scoped := b.Fields["scope"]
			if b.Status == StatusValid && !scoped && b.Fields["method"] != "tsa" && b.Index > start && !e.used[b.Index] {
				eligible = append(eligible, b)
			}
		}
	}
	out := matchStep(s, eligible, e.qualifies)
	e.outcomes = append(e.outcomes, out)
	done := infinity
	if out.k != 0 {
		done = out.k
		if e.spec.Order != OrderPending {
			done = max(out.k, e.prev)
		}
	}
	usedBefore := maps.Clone(e.used)
	e.recordAssignments(s, out)
	e.res.steps = append(e.res.steps, e.stepDetail(s, out))
	if out.k == 0 {
		if e.firstIncomplete == 0 {
			e.firstIncomplete = s.Step
		}
		e.recordMissing(s, out, usedBefore, start)
	}
	e.prev = done
}

func (e *declarationEval) recordAssignments(s RequireStep, out stepOutcome) {
	d, order := e.decl.Index, e.spec.Order
	for _, a := range out.assigned {
		line := s.Lines[a.line]
		e.res.satisfied = append(e.res.satisfied, Satisfaction{DeclaredBy: d, Step: s.Step, Line: line.Line, Index: a.block})
		e.used[a.block] = true
		// SPEC 5.8.6: guide does not report a signer whose edges go only to pattern lines
		if s.Step > 1 && order != OrderPending && a.block < e.prev && !(order == OrderGuide && !out.namedEdge[a.signer]) {
			signer := ""
			if i := slices.IndexFunc(e.later, func(b agreementBlock) bool { return b.Index == a.block }); i >= 0 {
				signer = e.later[i].Fields["signer"]
			}
			e.res.violations = append(e.res.violations, OrderViolation{DeclaredBy: d, Step: s.Step, Line: line.Line, Index: a.block, Method: line.Method, Signer: signer, Order: order})
		}
	}
}

func (e *declarationEval) stepDetail(s RequireStep, out stepOutcome) DeclarationStep {
	st := DeclarationStep{Step: s.Step, Any: s.Any, Need: out.need, Count: out.size, Complete: out.k != 0, Lines: []StepLine{}}
	if out.k == 0 && e.firstIncomplete != 0 && e.spec.Order != OrderGuide {
		st.BlockedBy = e.firstIncomplete
	}
	for j, l := range s.Lines {
		sl := StepLine{Line: l.Line, Blocks: []int{}}
		for _, a := range out.assigned {
			if a.line == j {
				sl.Blocks = append(sl.Blocks, a.block)
			}
		}
		sort.Ints(sl.Blocks)
		st.Lines = append(st.Lines, sl)
	}
	return st
}

func (e *declarationEval) recordMissing(s RequireStep, out stepOutcome, usedBefore map[int]bool, start int) {
	assignedSigners := map[string]bool{}
	filled := map[int]bool{}
	for _, a := range out.assigned {
		assignedSigners[a.signer] = true
		filled[a.line] = true
	}
	blockedBy := 0
	if e.firstIncomplete != s.Step && e.spec.Order != OrderGuide {
		blockedBy = e.firstIncomplete
	}
	for j, l := range s.Lines {
		if filled[j] && lineCap(s, l) != infinity {
			continue
		}
		rejected := []Rejection{}
		for _, b := range e.later {
			if assignedSigners[idOf(b.Fields)] || !targetMatches(l, b.Fields) {
				continue
			}
			reason := e.rejectReason(b, l, usedBefore, start)
			if reason == "" {
				continue
			}
			rejected = append(rejected, Rejection{Index: b.Index, Reason: reason})
			if reason == RejectRosterUnavailable {
				e.addCause("a roster cannot be obtained")
			}
			if reason == RejectUnresolved && isUndeterminedCode(b.Code) {
				if b.Code == KindOffline {
					e.addCause("offline")
				} else {
					e.addCause("network failure")
				}
			}
		}
		e.res.missing = append(e.res.missing, MissingRequirement{Requirement: l, Need: out.need - out.size, BlockedBy: blockedBy, Rejected: rejected})
	}
}

func (e *declarationEval) complete() bool {
	return !slices.ContainsFunc(e.outcomes, func(o stepOutcome) bool { return o.k == 0 })
}

func (e *declarationEval) decideStatus() {
	switch {
	case e.spec.Order == OrderStrict && len(e.res.violations) > 0:
		e.res.status = AgreementViolated
	case e.decl.Status == StatusUnresolved && isUndeterminedCode(e.decl.Code):
		e.res.status = AgreementUndetermined
		e.addCause("the declaring block was not checked (" + e.decl.Code + ")")
	case e.complete():
		e.res.status = AgreementComplete
	case len(e.causes) > 0:
		e.res.status = AgreementUndetermined
	default:
		e.res.status = AgreementPending
	}
}

func (e *declarationEval) nextStep() *NextStep {
	if e.complete() {
		return nil
	}
	idx := e.firstIncomplete - 1
	linesOf := func(k int) []Requirement {
		out := []Requirement{}
		for _, m := range e.res.missing {
			if m.Step == k+1 {
				out = append(out, m.Requirement)
			}
		}
		return out
	}
	left := func(o stepOutcome) int {
		if o.k != 0 {
			return 0
		}
		return o.need - o.size
	}
	n := &NextStep{DeclaredBy: e.decl.Index, Step: idx + 1, Need: left(e.outcomes[idx]), Candidates: linesOf(idx), Later: []LaterStep{}}
	for j, s := range e.spec.Steps[idx+1:] {
		n.Later = append(n.Later, LaterStep{Step: s.Step, Need: left(e.outcomes[idx+1+j]), Lines: linesOf(idx + 1 + j)})
	}
	return n
}

var agreementRank = map[string]int{AgreementComplete: 0, AgreementPending: 1, AgreementUndetermined: 2, AgreementUnsupported: 3, AgreementViolated: 4}

// valid and unresolved blocks declare requirements, so an unchecked chain is never complete
func evaluateAgreement(blocks []agreementBlock, oracle membershipOracle) Agreement {
	if oracle == nil {
		oracle = func(string, string) string { return MembershipUnavailable }
	}
	a := emptyAgreement()
	worst := ""
	for _, b := range blocks {
		if (b.Status != StatusValid && b.Status != StatusUnresolved) || b.Fields["require"] == "" {
			continue
		}
		parsed := ParseRequire(b.Fields["require"], b.Index)
		if len(parsed.Errors) > 0 {
			continue
		}
		a.Required = append(a.Required, parsed.Requirements...)
		var status, detail string
		steps := []DeclarationStep{}
		switch {
		case len(parsed.Unsupported) > 0:
			status, detail = AgreementUnsupported, strings.Join(parsed.Unsupported, "; ")
		case parsed.OverLimit != "":
			status, detail = AgreementUndetermined, parsed.OverLimit
		default:
			r := evaluateDeclaration(b, parsed, blocks, oracle)
			status, detail = r.status, r.detail
			if r.steps != nil {
				steps = r.steps
			}
			a.Missing = append(a.Missing, r.missing...)
			a.Violations = append(a.Violations, r.violations...)
			a.Satisfied = append(a.Satisfied, r.satisfied...)
			if r.next != nil {
				a.Next = append(a.Next, *r.next)
			}
		}
		a.Declarations = append(a.Declarations, Declaration{DeclaredBy: b.Index, Order: parsed.Spec.Order, Status: status, Detail: detail, Steps: steps})
		if worst == "" || agreementRank[status] > agreementRank[worst] {
			worst = status
		}
	}
	if worst != "" {
		a.Status = worst
	}
	return a
}

// --- member_of candidates (SPEC 5.8): the (roster, signer) pairs a verifier has to look up

type membershipQuery struct{ roster, id string }

func membershipQueries(blocks []agreementBlock) []membershipQuery {
	var out []membershipQuery
	seen := map[membershipQuery]bool{}
	for _, d := range blocks {
		if (d.Status != StatusValid && d.Status != StatusUnresolved) || d.Fields["require"] == "" {
			continue
		}
		parsed := ParseRequire(d.Fields["require"], d.Index)
		if len(parsed.Errors) > 0 || len(parsed.Unsupported) > 0 || parsed.OverLimit != "" {
			continue
		}
		for _, r := range parsed.Requirements {
			if r.Attributes.MemberOf == "" {
				continue
			}
			for _, b := range blocks {
				if _, scoped := b.Fields["scope"]; b.Index <= d.Index || b.Status != StatusValid || scoped || !targetMatches(r, b.Fields) {
					continue
				}
				q := membershipQuery{r.Attributes.MemberOf, idOf(b.Fields)}
				if !seen[q] {
					seen[q] = true
					out = append(out, q)
				}
			}
		}
	}
	return out
}

func jsNonSpace(s string) bool { return !strings.ContainsFunc(s, isJSSpace) }
