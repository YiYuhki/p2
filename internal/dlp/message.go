package dlp

import (
	"bytes"
	"path"
	"strconv"
	"strings"

	"github.com/yiyuhki/p2/internal/mimeproc"
)

// messageHeaderFields are header fields that mark a header block as that of
// an RFC 5322 message (see looksLikeMessage).
var messageHeaderFields = map[string]bool{
	"from": true, "to": true, "cc": true, "subject": true, "date": true, "message-id": true,
	"mime-version": true, "received": true, "return-path": true, "reply-to": true,
	"sender": true, "delivered-to": true, "content-type": true, "content-transfer-encoding": true,
}

// looksLikeMessage reports a file that is an RFC 5322 message, whatever it
// was declared as: named *.eml, or starting with a header block that has a
// message header field. Such a file is unpacked as a message (see
// extractor.message) so its encoded parts are decoded; it is also scanned
// as text, so a text file that merely looks like one loses nothing.
func looksLikeMessage(ext string, data []byte) bool {
	if ext == ".eml" {
		return true
	}
	if len(data) == 0 || !isMessageData(data) {
		return false
	}
	head := data[:min(len(data), 64<<10)]
	for len(head) > 0 {
		line := head
		if i := bytes.IndexByte(head, '\n'); i >= 0 {
			line, head = head[:i], head[i+1:]
		} else {
			head = nil
		}
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			return false // end of the header block
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // folded continuation
		}
		i := bytes.IndexByte(line, ':')
		if i <= 0 {
			return false // not a header block
		}
		if messageHeaderFields[strings.ToLower(string(bytes.TrimSpace(line[:i])))] {
			return true
		}
	}
	return false
}

// message unpacks an RFC 5322 message found inside an attachment (an .eml
// file, or a message declared as some other type, at the top level or in an
// archive): the subject and every leaf part, decoded from its transfer
// encoding, are extracted like any other file. Each attached message is one
// nesting level (Limits.MaxDepth), and decoded bodies are charged to the
// inflate budget. declared is false when the file was only sniffed as a
// message (not named .eml, not declared message/*): it was scanned as text
// already, so a parse failure is not a problem worth reporting — memos and
// logs that start with "To:" or "Date:" lines are ordinary attachments.
func (x *extractor) message(loc string, data []byte, depth int, declared bool) {
	if depth >= x.lim.MaxDepth {
		x.tooDeep(loc)
		return
	}
	root, err := mimeproc.Parse(data)
	if err != nil {
		if declared {
			x.problem(loc, "첨부 메일 구조 해석 실패 (원문만 텍스트로 검사)")
		}
		return
	}
	if subj := root.Header.Get("Subject"); subj != "" {
		x.add(loc+" > 제목", mimeproc.DecodeHeaderAll(subj))
	}
	leaves := 0
	var walk func(p *mimeproc.Part) bool
	walk = func(p *mimeproc.Part) bool {
		if x.cancelled(loc) {
			return false
		}
		if p.IsMultipart() {
			for _, c := range p.Children {
				if !walk(c) {
					return false
				}
			}
			return true
		}
		if leaves++; leaves > x.lim.MaxEntries {
			x.tooMany(loc, "첨부 메일")
			return false
		}
		body := p.DecodeBody()
		if !x.charge(loc, int64(len(body))) || !x.hold(loc, int64(len(body))) {
			return false
		}
		defer x.drop(int64(len(body)))
		mt, params := p.MediaType()
		name := p.Filename()
		sub := under(loc, name)
		if name == "" {
			sub = loc + " > 파트 " + strconv.Itoa(leaves)
		}
		switch {
		case strings.HasPrefix(mt, "message/") && isMessageData(body):
			x.add(sub, decodeText(body))
			x.message(sub, body, depth+1, true)
		case strings.HasPrefix(mt, "text/") && params["charset"] != "" && !looksLikeMessage(strings.ToLower(path.Ext(name)), body):
			if _, err := mimeproc.ToUTF8(params["charset"], body); err == nil {
				x.text(sub, name, mt, params, body, depth+1)
				break
			}
			x.fileTyped(sub, name, mt, params, body, depth+1)
		default:
			x.fileTyped(sub, name, mt, params, body, depth+1)
		}
		return true
	}
	walk(root)
}
