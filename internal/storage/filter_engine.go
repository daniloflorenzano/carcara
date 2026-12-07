package storage

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokIdent
	tokString
	tokNumber
	tokBool
	tokAnd
	tokOr
	tokNot
	tokLParen
	tokRParen
	tokEq
	tokNeq
	tokLt
	tokLte
	tokGt
	tokGte
	tokContains
)

type token struct {
	kind tokenKind
	val  string
}

type fieldSpec struct {
	column string
	ftype  string // "string", "int", "float", "bool"
}

var filterFields = map[string]fieldSpec{
	"sni":                {column: "sni", ftype: "string"},
	"host":               {column: "sni", ftype: "string"},
	"destination":        {column: "destination", ftype: "string"},
	"dst":                {column: "destination", ftype: "string"},
	"src":                {column: "source_addr", ftype: "string"},
	"source":             {column: "source_addr", ftype: "string"},
	"protocol":           {column: "protocol", ftype: "string"},
	"proto":              {column: "protocol", ftype: "string"},
	"parity.score":       {column: "parity_score", ftype: "int"},
	"score":              {column: "parity_score", ftype: "int"},
	"tls.pqc":            {column: "pqc_supported", ftype: "bool"},
	"pqc":                {column: "pqc_supported", ftype: "bool"},
	"tls.pqc_keyshare":   {column: "pqc_key_share_sent", ftype: "bool"},
	"tls.psk":            {column: "psk_resumed", ftype: "bool"},
	"psk":                {column: "psk_resumed", ftype: "bool"},
	"tls.resumed":        {column: "psk_resumed", ftype: "bool"},
	"tls.early_data":     {column: "early_data", ftype: "bool"},
	"tls.grease":         {column: "grease_present", ftype: "bool"},
	"tls.ja4":            {column: "ja4", ftype: "string"},
	"ja4":                {column: "ja4", ftype: "string"},
	"http2.akamai":       {column: "akamai_h2_fingerprint", ftype: "string"},
	"akamai":             {column: "akamai_h2_fingerprint", ftype: "string"},
	"http.method":        {column: "method", ftype: "string"},
	"method":             {column: "method", ftype: "string"},
	"http.path":          {column: "path", ftype: "string"},
	"http.ua":            {column: "user_agent", ftype: "string"},
	"user_agent":         {column: "user_agent", ftype: "string"},
	"alpn":               {column: "alpn", ftype: "string"},
	"upstream":           {column: "upstream_mode", ftype: "string"},
	"no":                 {column: "session_number", ftype: "int"},
	"id":                 {column: "id", ftype: "int"},
	"handshake_ms":       {column: "handshake_ms", ftype: "float"},
	"info":               {column: "info", ftype: "string"},
}

// ValidateFilter checks whether a Wireshark-style display filter expression is valid.
func ValidateFilter(expr string) error {
	_, _, err := CompileFilter(expr)
	return err
}

// CompileFilter translates a Wireshark-style filter expression into a parameterized SQL WHERE clause
// (without the "WHERE" keyword). Empty input returns ("1=1", nil, nil).
func CompileFilter(expr string) (string, []any, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return "1=1", nil, nil
	}

	tokens, err := tokenizeFilter(trimmed)
	if err != nil {
		return "", nil, err
	}
	if len(tokens) == 1 && tokens[0].kind == tokEOF {
		return "1=1", nil, nil
	}

	// Single bare identifier/string shortcut: match across SNI, JA4, protocol, or info.
	if len(tokens) == 2 && (tokens[0].kind == tokIdent || tokens[0].kind == tokString) && tokens[1].kind == tokEOF {
		like := "%" + strings.ToLower(tokens[0].val) + "%"
		return "(LOWER(sni) LIKE ? OR LOWER(destination) LIKE ? OR LOWER(ja4) LIKE ? OR LOWER(protocol) LIKE ? OR LOWER(info) LIKE ?)",
			[]any{like, like, like, like, like}, nil
	}

	p := &filterParser{tokens: tokens}
	sqlStr, args, err := p.parseOr()
	if err != nil {
		return "", nil, err
	}
	if p.peek().kind != tokEOF {
		return "", nil, fmt.Errorf("unexpected token %q", p.peek().val)
	}
	return sqlStr, args, nil
}

func tokenizeFilter(input string) ([]token, error) {
	var out []token
	i := 0
	for i < len(input) {
		ch := input[i]
		if unicode.IsSpace(rune(ch)) {
			i++
			continue
		}
		if strings.HasPrefix(input[i:], "&&") {
			out = append(out, token{kind: tokAnd, val: "&&"})
			i += 2
			continue
		}
		if strings.HasPrefix(input[i:], "||") {
			out = append(out, token{kind: tokOr, val: "||"})
			i += 2
			continue
		}
		if strings.HasPrefix(input[i:], "==") {
			out = append(out, token{kind: tokEq, val: "=="})
			i += 2
			continue
		}
		if strings.HasPrefix(input[i:], "!=") {
			out = append(out, token{kind: tokNeq, val: "!="})
			i += 2
			continue
		}
		if strings.HasPrefix(input[i:], "<=") {
			out = append(out, token{kind: tokLte, val: "<="})
			i += 2
			continue
		}
		if strings.HasPrefix(input[i:], ">=") {
			out = append(out, token{kind: tokGte, val: ">="})
			i += 2
			continue
		}
		switch ch {
		case '!':
			out = append(out, token{kind: tokNot, val: "!"})
			i++
			continue
		case '(':
			out = append(out, token{kind: tokLParen, val: "("})
			i++
			continue
		case ')':
			out = append(out, token{kind: tokRParen, val: ")"})
			i++
			continue
		case '<':
			out = append(out, token{kind: tokLt, val: "<"})
			i++
			continue
		case '>':
			out = append(out, token{kind: tokGt, val: ">"})
			i++
			continue
		case '"', '\'':
			quote := ch
			i++
			var sb strings.Builder
			closed := false
			for i < len(input) {
				if input[i] == '\\' && i+1 < len(input) {
					sb.WriteByte(input[i+1])
					i += 2
					continue
				}
				if input[i] == quote {
					closed = true
					i++
					break
				}
				sb.WriteByte(input[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string literal")
			}
			out = append(out, token{kind: tokString, val: sb.String()})
			continue
		}

		if (ch >= '0' && ch <= '9') || (ch == '-' && i+1 < len(input) && input[i+1] >= '0' && input[i+1] <= '9') {
			start := i
			i++
			for i < len(input) && ((input[i] >= '0' && input[i] <= '9') || input[i] == '.') {
				i++
			}
			out = append(out, token{kind: tokNumber, val: input[start:i]})
			continue
		}

		if isIdentStart(ch) {
			start := i
			i++
			for i < len(input) && isIdentChar(input[i]) {
				i++
			}
			word := input[start:i]
			lower := strings.ToLower(word)
			switch lower {
			case "and":
				out = append(out, token{kind: tokAnd, val: word})
			case "or":
				out = append(out, token{kind: tokOr, val: word})
			case "not":
				out = append(out, token{kind: tokNot, val: word})
			case "contains":
				out = append(out, token{kind: tokContains, val: word})
			case "true", "false":
				out = append(out, token{kind: tokBool, val: lower})
			default:
				out = append(out, token{kind: tokIdent, val: word})
			}
			continue
		}

		return nil, fmt.Errorf("unexpected character %q at position %d", ch, i)
	}
	out = append(out, token{kind: tokEOF})
	return out, nil
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentChar(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':'
}

type filterParser struct {
	tokens []token
	pos    int
}

func (p *filterParser) peek() token {
	if p.pos >= len(p.tokens) {
		return token{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *filterParser) next() token {
	t := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return t
}

func (p *filterParser) parseOr() (string, []any, error) {
	leftSQL, leftArgs, err := p.parseAnd()
	if err != nil {
		return "", nil, err
	}
	for p.peek().kind == tokOr {
		p.next()
		rightSQL, rightArgs, err := p.parseAnd()
		if err != nil {
			return "", nil, err
		}
		leftSQL = "(" + leftSQL + " OR " + rightSQL + ")"
		leftArgs = append(leftArgs, rightArgs...)
	}
	return leftSQL, leftArgs, nil
}

func (p *filterParser) parseAnd() (string, []any, error) {
	leftSQL, leftArgs, err := p.parseUnary()
	if err != nil {
		return "", nil, err
	}
	for p.peek().kind == tokAnd {
		p.next()
		rightSQL, rightArgs, err := p.parseUnary()
		if err != nil {
			return "", nil, err
		}
		leftSQL = "(" + leftSQL + " AND " + rightSQL + ")"
		leftArgs = append(leftArgs, rightArgs...)
	}
	return leftSQL, leftArgs, nil
}

func (p *filterParser) parseUnary() (string, []any, error) {
	if p.peek().kind == tokNot {
		p.next()
		subSQL, subArgs, err := p.parseUnary()
		if err != nil {
			return "", nil, err
		}
		return "(NOT (" + subSQL + "))", subArgs, nil
	}
	if p.peek().kind == tokLParen {
		p.next()
		subSQL, subArgs, err := p.parseOr()
		if err != nil {
			return "", nil, err
		}
		if p.peek().kind != tokRParen {
			return "", nil, fmt.Errorf("expected closing ')'")
		}
		p.next()
		return "(" + subSQL + ")", subArgs, nil
	}
	return p.parseComparison()
}

func (p *filterParser) parseComparison() (string, []any, error) {
	fieldTok := p.next()
	if fieldTok.kind != tokIdent {
		return "", nil, fmt.Errorf("expected field name, got %q", fieldTok.val)
	}
	spec, ok := filterFields[strings.ToLower(fieldTok.val)]
	if !ok {
		return "", nil, fmt.Errorf("unknown filter field %q", fieldTok.val)
	}

	opTok := p.peek()
	// Allow bare boolean field like "tls.pqc" as shorthand for "tls.pqc == true"
	if spec.ftype == "bool" && (opTok.kind == tokEOF || opTok.kind == tokAnd || opTok.kind == tokOr || opTok.kind == tokRParen) {
		return spec.column + " = ?", []any{1}, nil
	}

	p.next()
	valTok := p.next()
	if valTok.kind != tokString && valTok.kind != tokNumber && valTok.kind != tokBool && valTok.kind != tokIdent {
		return "", nil, fmt.Errorf("expected comparison value after %q", opTok.val)
	}

	switch opTok.kind {
	case tokContains:
		if spec.ftype != "string" {
			return "", nil, fmt.Errorf("'contains' requires a string field, got %q", fieldTok.val)
		}
		return fmt.Sprintf("LOWER(%s) LIKE ?", spec.column), []any{"%" + strings.ToLower(valTok.val) + "%"}, nil

	case tokEq, tokNeq, tokLt, tokLte, tokGt, tokGte:
		sqlOp := map[tokenKind]string{
			tokEq:  "=",
			tokNeq: "!=",
			tokLt:  "<",
			tokLte: "<=",
			tokGt:  ">",
			tokGte: ">=",
		}[opTok.kind]

		typedVal, err := coerceFilterValue(spec, valTok)
		if err != nil {
			return "", nil, fmt.Errorf("field %q: %w", fieldTok.val, err)
		}
		if spec.ftype == "string" && (opTok.kind == tokEq || opTok.kind == tokNeq) {
			return fmt.Sprintf("LOWER(%s) %s LOWER(?)", spec.column, sqlOp), []any{typedVal}, nil
		}
		return fmt.Sprintf("%s %s ?", spec.column, sqlOp), []any{typedVal}, nil

	default:
		return "", nil, fmt.Errorf("expected operator (==, !=, <, <=, >, >=, contains), got %q", opTok.val)
	}
}

func coerceFilterValue(spec fieldSpec, tok token) (any, error) {
	switch spec.ftype {
	case "bool":
		switch strings.ToLower(tok.val) {
		case "true", "1":
			return 1, nil
		case "false", "0":
			return 0, nil
		default:
			return nil, fmt.Errorf("expected boolean true/false, got %q", tok.val)
		}
	case "int":
		v, err := strconv.ParseInt(tok.val, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("expected integer, got %q", tok.val)
		}
		return v, nil
	case "float":
		v, err := strconv.ParseFloat(tok.val, 64)
		if err != nil {
			return nil, fmt.Errorf("expected number, got %q", tok.val)
		}
		return v, nil
	default:
		return tok.val, nil
	}
}
