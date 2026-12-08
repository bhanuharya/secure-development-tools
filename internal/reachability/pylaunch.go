package reachability

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// pyCLIBinToDist maps common Python CLI executable names to their normalized
// PyPI distribution names.
var pyCLIBinToDist = map[string][]string{
	"uvicorn":          {"uvicorn"},
	"gunicorn":         {"gunicorn"},
	"celery":           {"celery"},
	"daphne":           {"daphne"},
	"hypercorn":        {"hypercorn"},
	"granian":          {"granian"},
	"waitress-serve":   {"waitress"},
	"uwsgi":            {"uwsgi"},
	"flask":            {"flask"},
	"fastapi":          {"fastapi", "fastapi-cli"},
	"alembic":          {"alembic"},
	"dramatiq":         {"dramatiq"},
	"rq":               {"rq"},
	"huey_consumer":    {"huey"},
	"huey_consumer.py": {"huey"},
	"supervisord":      {"supervisor"},
	"supervisorctl":    {"supervisor"},
	"flower":           {"flower"},
	"prefect":          {"prefect"},
	"dagster":          {"dagster"},
	"airflow":          {"apache-airflow"},
	"streamlit":        {"streamlit"},
	"pytest":           {"pytest"},
	"py.test":          {"pytest"},
	"mypy":             {"mypy"},
	"ruff":             {"ruff"},
	"black":            {"black"},
	"flake8":           {"flake8"},
	"pylint":           {"pylint"},
	"isort":            {"isort"},
	"bandit":           {"bandit"},
	"jupyter":          {"jupyter", "jupyterlab", "notebook"},
	"jupyter-lab":      {"jupyterlab"},
	"jupyter-notebook": {"notebook"},
}

// pyCLIRunnerDists lists Python server, worker, and migration packages that are
// routinely started from a command line or external deployment manifest without
// being imported by application code. When no local launch file names them, we
// keep them and their transitive dependencies "unknown" rather than "unreachable".
var pyCLIRunnerDists = map[string]bool{
	"uvicorn":     true,
	"gunicorn":    true,
	"celery":      true,
	"daphne":      true,
	"hypercorn":   true,
	"waitress":    true,
	"uwsgi":       true,
	"granian":     true,
	"supervisor":  true,
	"dramatiq":    true,
	"rq":          true,
	"huey":        true,
	"flower":      true,
	"alembic":     true,
	"fastapi-cli": true,
}

var pyLaunchWrappers = map[string]bool{
	"exec": true, "env": true, "nohup": true, "tini": true, "dumb-init": true,
	"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true,
	"poetry": true, "uv": true, "pipenv": true, "pdm": true, "hatch": true, "rye": true,
	"run": true, "time": true, "timeout": true, "nice": true, "sudo": true,
	"python": true, "python3": true, "pypy": true, "pypy3": true,
	"cd": true, "echo": true, "export": true, "set": true, "unset": true,
	"if": true, "then": true, "else": true, "elif": true, "fi": true,
	"for": true, "while": true, "do": true, "done": true, "case": true, "esac": true,
	"true": true, "false": true, "test": true, "sleep": true, "wait": true, "exit": true,
}

var (
	dockerfileLaunchRe = regexp.MustCompile(`(?i)^\s*(?:CMD|ENTRYPOINT)\s+(.+)$`)
	composeCmdLineRe   = regexp.MustCompile(`(?i)^(\s*)(?:command|entrypoint)\s*:\s*(.*)$`)
	pyEntryPointRe     = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_.]*$`)
	pyShellInstallRe   = regexp.MustCompile(`(?i)\b(?:pip3?|uv\s+pip|poetry|pipenv|apt-get|apk)\s+(?:install|add|sync|lock)\b`)
	pyVersionedBinRe   = regexp.MustCompile(`^python3?(?:\.\d+)*$`)
)

func isPyLaunchFile(name string) bool {
	lower := strings.ToLower(name)
	if lower == "dockerfile" || strings.HasPrefix(lower, "dockerfile.") || strings.HasSuffix(lower, ".dockerfile") {
		return true
	}
	if lower == "procfile" || strings.HasPrefix(lower, "procfile.") {
		return true
	}
	if lower == "pyproject.toml" {
		return true
	}
	if (strings.HasPrefix(lower, "docker-compose") || strings.HasPrefix(lower, "compose")) &&
		(strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")) {
		return true
	}
	if strings.HasSuffix(lower, ".sh") {
		return true
	}
	return false
}

func (inv *inventory) readPyLaunchFiles() {
	if inv.pyLaunchRead {
		return
	}
	inv.pyLaunchRead = true
	inv.pyLaunched = map[string]string{}
	inv.pyLaunchedMods = map[string]string{}
	for _, f := range inv.pyLaunchFiles {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		rel, _ := filepath.Rel(inv.root, f)
		relSlash := filepath.ToSlash(rel)
		lower := strings.ToLower(filepath.Base(f))
		text := string(raw)
		switch {
		case lower == "dockerfile" || strings.HasPrefix(lower, "dockerfile.") || strings.HasSuffix(lower, ".dockerfile"):
			inv.parseDockerfileLaunches(text, relSlash)
		case lower == "procfile" || strings.HasPrefix(lower, "procfile."):
			inv.parseProcfileLaunches(text, relSlash)
		case lower == "pyproject.toml":
			inv.parsePyprojectScriptLaunches(text, relSlash)
		case strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml"):
			inv.parseComposeLaunches(text, relSlash)
		case strings.HasSuffix(lower, ".sh"):
			inv.parseShellLaunches(text, relSlash)
		}
	}
}

func (inv *inventory) recordPyLaunchedDist(dist, file string) {
	norm := pyNormDist(dist)
	if norm == "" || norm == "python" {
		return
	}
	if _, seen := inv.pyLaunched[norm]; !seen {
		inv.pyLaunched[norm] = file
	}
}

func (inv *inventory) recordPyLaunchedMod(mod, file string) {
	mod = strings.ToLower(strings.TrimSpace(mod))
	if mod == "" || mod == "python" {
		return
	}
	if _, seen := inv.pyLaunchedMods[mod]; !seen {
		inv.pyLaunchedMods[mod] = file
	}
}

func (inv *inventory) pyLaunchedFile(dist string) (string, bool) {
	inv.readPyLaunchFiles()
	if file, ok := inv.pyLaunched[pyNormDist(dist)]; ok {
		return file, true
	}
	candidates, _ := importNames(dist)
	for _, cand := range candidates {
		if file, ok := inv.pyLaunchedMods[cand]; ok {
			return file, true
		}
	}
	return "", false
}

func unfoldLineContinuations(text string) []string {
	var out []string
	var cur strings.Builder
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimRight(line, " \t")
		if strings.HasSuffix(trimmed, `\`) {
			cur.WriteString(strings.TrimSuffix(trimmed, `\`))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(line)
		out = append(out, cur.String())
		cur.Reset()
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func (inv *inventory) parseDockerfileLaunches(text, relSlash string) {
	for _, line := range unfoldLineContinuations(text) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := dockerfileLaunchRe.FindStringSubmatch(trimmed)
		if m == nil {
			continue
		}
		inv.recordLaunchCommand(m[1], relSlash)
	}
}

func (inv *inventory) parseProcfileLaunches(text, relSlash string) {
	for _, line := range unfoldLineContinuations(text) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		colon := strings.IndexByte(trimmed, ':')
		if colon <= 0 {
			continue
		}
		inv.recordLaunchCommand(trimmed[colon+1:], relSlash)
	}
}

func (inv *inventory) parsePyprojectScriptLaunches(text, relSlash string) {
	section := ""
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section != "project.scripts" &&
			section != "project.gui-scripts" &&
			section != "tool.poetry.scripts" &&
			section != "tool.poe.tasks" &&
			section != "tool.pdm.scripts" {
			continue
		}
		m := tomlKVRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		val := strings.TrimSpace(m[2])
		for _, qm := range quotedItemRe.FindAllStringSubmatch(val, -1) {
			item := strings.TrimSpace(qm[1])
			if item == "" {
				continue
			}
			if em := pyEntryPointRe.FindStringSubmatch(item); em != nil {
				mod := strings.ToLower(em[1])
				inv.recordPyLaunchedMod(mod, relSlash)
				inv.recordPyLaunchedDist(mod, relSlash)
				continue
			}
			inv.recordLaunchCommand(item, relSlash)
		}
	}
}

func (inv *inventory) parseComposeLaunches(text, relSlash string) {
	inCmdBlock := false
	cmdIndent := -1
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if inCmdBlock {
			if indent > cmdIndent && strings.HasPrefix(trimmed, "-") {
				inv.recordLaunchCommand(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")), relSlash)
				continue
			}
			if indent <= cmdIndent {
				inCmdBlock = false
				cmdIndent = -1
			}
		}
		if m := composeCmdLineRe.FindStringSubmatch(line); m != nil {
			val := strings.TrimSpace(m[2])
			if val == "" || val == "|" || val == ">" {
				inCmdBlock = true
				cmdIndent = len(m[1])
			} else {
				inv.recordLaunchCommand(val, relSlash)
			}
		}
	}
}

func (inv *inventory) parseShellLaunches(text, relSlash string) {
	for _, line := range unfoldLineContinuations(text) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if pyShellInstallRe.MatchString(trimmed) {
			continue
		}
		inv.recordLaunchCommand(trimmed, relSlash)
	}
}

func tokenizeLaunchCommand(cmd string) []string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	inQuote := byte(0)
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' && i+1 < len(cmd) {
				i++
				cur.WriteByte(cmd[i])
				continue
			}
			if c == inQuote {
				inQuote = 0
				flush()
				continue
			}
			// Split inner shell commands like `sh -c "uvicorn app:app && celery -A proj worker"`.
			if c == ' ' || c == '\t' {
				flush()
				continue
			}
			if c == ';' || c == '|' || c == '&' {
				flush()
				tokens = append(tokens, ";")
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '"', '\'':
			flush()
			inQuote = c
		case ' ', '\t', '[', ']', ',':
			flush()
		case ';', '|', '&':
			flush()
			tokens = append(tokens, ";")
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return tokens
}

func (inv *inventory) recordLaunchCommand(cmd, relSlash string) {
	tokens := tokenizeLaunchCommand(cmd)
	atCmdStart := true
	expectModule := false
	expectWorkerClass := false

	for _, rawTok := range tokens {
		tok := strings.TrimSpace(rawTok)
		if tok == "" {
			continue
		}
		if tok == ";" {
			atCmdStart = true
			expectModule = false
			expectWorkerClass = false
			continue
		}
		if expectModule {
			expectModule = false
			top := strings.ToLower(strings.Split(tok, ".")[0])
			inv.recordPyLaunchedMod(top, relSlash)
			inv.recordPyLaunchedDist(top, relSlash)
			continue
		}
		if expectWorkerClass {
			expectWorkerClass = false
			top := strings.ToLower(strings.Split(tok, ".")[0])
			inv.recordPyLaunchedMod(top, relSlash)
			inv.recordPyLaunchedDist(top, relSlash)
			if dists, ok := pyCLIBinToDist[top]; ok {
				for _, d := range dists {
					inv.recordPyLaunchedDist(d, relSlash)
				}
			}
			continue
		}

		// Handle `--worker-class=uvicorn.workers.UvicornWorker` or `-k=uvicorn...`
		if strings.HasPrefix(tok, "--worker-class=") || strings.HasPrefix(tok, "-k=") {
			val := tok[strings.IndexByte(tok, '=')+1:]
			top := strings.ToLower(strings.Split(val, ".")[0])
			inv.recordPyLaunchedMod(top, relSlash)
			inv.recordPyLaunchedDist(top, relSlash)
			continue
		}
		if tok == "-m" {
			expectModule = true
			continue
		}
		if tok == "-k" || tok == "--worker-class" {
			expectWorkerClass = true
			continue
		}
		if strings.HasPrefix(tok, "-") {
			if tok == "-c" {
				atCmdStart = true
			}
			continue
		}
		// Skip env assignments like `PORT=8000` at the start of a command.
		if atCmdStart && strings.Contains(tok, "=") && !strings.HasPrefix(tok, "/") {
			continue
		}

		base := filepath.Base(tok)
		lowerBase := strings.ToLower(base)

		// Always recognize known Python CLI executables or worker classes anywhere in the command.
		if dists, ok := pyCLIBinToDist[lowerBase]; ok {
			for _, d := range dists {
				inv.recordPyLaunchedDist(d, relSlash)
			}
			inv.recordPyLaunchedMod(strings.ReplaceAll(pyNormDist(lowerBase), "-", "_"), relSlash)
		}
		if dot := strings.IndexByte(lowerBase, '.'); dot > 0 {
			head := lowerBase[:dot]
			if dists, ok := pyCLIBinToDist[head]; ok {
				for _, d := range dists {
					inv.recordPyLaunchedDist(d, relSlash)
				}
				inv.recordPyLaunchedMod(head, relSlash)
			}
		}

		if atCmdStart {
			if pyLaunchWrappers[lowerBase] || pyVersionedBinRe.MatchString(lowerBase) {
				// Wrapper command: the next non-flag token is still a command executable.
				continue
			}
			inv.recordPyLaunchedDist(lowerBase, relSlash)
			inv.recordPyLaunchedMod(strings.ReplaceAll(pyNormDist(lowerBase), "-", "_"), relSlash)
			atCmdStart = false
		}
	}
}
