// 이 파일: 터미널에서 질문을 표시하고 기본값과 답의 형식을 처리합니다.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// prompter 는 한 줄씩 묻고 답을 읽습니다 (시험에서는 in/out 을 바꿔 끼움).
type prompter struct {
	in  *bufio.Reader
	out io.Writer
}

func newPrompter() *prompter { return &prompter{in: bufio.NewReader(os.Stdin), out: os.Stdout} }

// stdinIsTerminal 은 사람이 터미널에서 실행했는지 봅니다.
func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// wantsWizard: 터미널이고 인자가 하나도 없으면 질문형으로 설치합니다.
func wantsWizard(args []string) bool { return len(args) == 0 && stdinIsTerminal() }

// ask 는 질문을 보여 주고 답을 돌려줍니다. 빈 답이면 def.
func (p *prompter) ask(question, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(p.out, "%s [%s]: ", question, def)
	} else {
		fmt.Fprintf(p.out, "%s: ", question)
	}
	line, err := p.in.ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		fmt.Fprintln(p.out)
		return "", fmt.Errorf("입력이 끝나 설치를 멈춥니다")
	}
	if line = strings.TrimSpace(line); line == "" {
		return def, nil
	}
	return line, nil
}

// need 는 빈 답을 받지 않고 다시 묻습니다.
func (p *prompter) need(question string) (string, error) {
	for {
		v, err := p.ask(question, "")
		if err != nil || v != "" {
			return v, err
		}
		fmt.Fprintln(p.out, "  값을 입력하세요.")
	}
}

// yes 는 예/아니오를 묻습니다.
func (p *prompter) yes(question string, def bool) (bool, error) {
	hint := "y/N"
	if def {
		hint = "Y/n"
	}
	for {
		fmt.Fprintf(p.out, "%s [%s]: ", question, hint)
		line, err := p.in.ReadString('\n')
		if err != nil && (err != io.EOF || line == "") {
			fmt.Fprintln(p.out)
			return false, fmt.Errorf("입력이 끝나 설치를 멈춥니다")
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "":
			return def, nil
		case "y", "yes", "예", "네":
			return true, nil
		case "n", "no", "아니오", "아니요":
			return false, nil
		}
		fmt.Fprintln(p.out, "  y 또는 n 으로 답하세요.")
	}
}

// pick 은 번호로 고르게 합니다. 돌려주는 값은 0부터 시작하는 순번입니다.
func (p *prompter) pick(question string, choices []string, def int) (int, error) {
	for i, c := range choices {
		fmt.Fprintf(p.out, "  %d) %s\n", i+1, c)
	}
	for {
		v, err := p.ask(question, fmt.Sprint(def+1))
		if err != nil {
			return 0, err
		}
		var n int
		if _, err := fmt.Sscan(v, &n); err == nil && n >= 1 && n <= len(choices) {
			return n - 1, nil
		}
		fmt.Fprintf(p.out, "  1~%d 중에서 고르세요.\n", len(choices))
	}
}
