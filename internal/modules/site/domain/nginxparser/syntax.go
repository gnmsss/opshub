// Package nginxparser parses Nginx configuration without executing it.
package nginxparser

import (
	"errors"
	"strings"
)

const (
	ManagedSiteHeader   = "# Managed by OpsHub — do not edit by hand; changes will be overwritten."
	ManagedCommonHeader = "# Managed by OpsHub — do not edit."
)

func HasHeader(data, header string) bool {
	first, _, _ := strings.Cut(data, "\n")
	return strings.TrimSuffix(first, "\r") == header
}

const (
	maxTokens = 40000
	maxDepth  = 32
)

type File struct {
	Path, Canonical string
	Text            string
	Nodes           []*Node
}

type Node struct {
	File     *File
	Line     int
	EndLine  int
	Name     string
	Args     []string
	Block    bool
	Children []*Node
}

type token struct {
	word   string
	line   int
	kind   byte
	quoted bool
}

var errSyntax = errors.New("Nginx configuration syntax or limits")

func Parse(path, canonical, content string) (*File, error) {
	tokens, err := lex(content)
	if err != nil {
		return nil, err
	}
	file := &File{Path: path, Canonical: canonical, Text: content}
	file.Nodes, err = readBlock(file, &tokens, 0, nil)
	return file, err
}

func lex(content string) ([]token, error) {
	var out []token
	var word strings.Builder
	line, start := 1, 1
	var quote byte
	var active, variable, quoted bool
	startWord := func() {
		if !active {
			active, start = true, line
		}
	}
	flush := func() {
		if active {
			out = append(out, token{word: word.String(), line: start, quoted: quoted})
			word.Reset()
			active, quoted = false, false
		}
	}
	for i := 0; i < len(content); i++ {
		c := content[i]
		if len(out) > maxTokens || word.Len() > 8192 || c == 0 {
			return nil, errSyntax
		}
		switch {
		case c == '\\':
			startWord()
			i++
			if i == len(content) {
				return nil, errSyntax
			}
			escaped := content[i]
			if escaped == '\n' {
				line++
			} else {
				if !strings.ContainsRune(" \t\r\\\"'{};#", rune(escaped)) {
					word.WriteByte('\\')
				}
				word.WriteByte(escaped)
			}
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				word.WriteByte(c)
				if c == '\n' {
					line++
				}
			}
		case variable:
			word.WriteByte(c)
			if c == '}' {
				variable = false
			}
		case c == '$' && i+2 < len(content) && content[i+1] == '{' && identifierStart(content[i+2]):
			startWord()
			word.WriteByte('$')
			word.WriteByte('{')
			i++
			variable = true
		case c == '\'', c == '"':
			startWord()
			quote, quoted = c, true
		case c == '#' && !active:
			for i+1 < len(content) && content[i+1] != '\n' {
				i++
			}
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			flush()
			if c == '\n' {
				line++
			}
		case c == '{' || c == '}' || c == ';':
			flush()
			out = append(out, token{line: line, kind: c})
		default:
			startWord()
			word.WriteByte(c)
		}
	}
	flush()
	if quote != 0 || variable || len(out) > maxTokens {
		return nil, errSyntax
	}
	return out, nil
}

func identifierStart(c byte) bool {
	return c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

func readBlock(file *File, rest *[]token, depth int, endLine *int) ([]*Node, error) {
	if depth > maxDepth {
		return nil, errSyntax
	}
	var nodes []*Node
	var words []token
	for len(*rest) > 0 {
		t := (*rest)[0]
		*rest = (*rest)[1:]
		switch t.kind {
		case '}':
			if depth == 0 || len(words) > 0 {
				return nil, errSyntax
			}
			*endLine = t.line
			return nodes, nil
		case '{', ';':
			if len(words) == 0 || words[0].word == "" && !(depth > 0 && words[0].quoted && len(words) >= 2) {
				return nil, errSyntax
			}
			node := &Node{File: file, Name: words[0].word, Line: words[0].line, EndLine: t.line, Block: t.kind == '{'}
			for _, w := range words[1:] {
				node.Args = append(node.Args, w.word)
			}
			if node.Block {
				var err error
				node.Children, err = readBlock(file, rest, depth+1, &node.EndLine)
				if err != nil {
					return nil, err
				}
			}
			nodes, words = append(nodes, node), nil
		default:
			words = append(words, t)
		}
	}
	if depth > 0 || len(words) > 0 {
		return nil, errSyntax
	}
	return nodes, nil
}
