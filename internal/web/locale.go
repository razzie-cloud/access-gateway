package web

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"time"

	"golang.org/x/text/language"
)

// Language's zero value uses the English source messages.
type Language string

const Hungarian Language = "hu"

var languageMatcher = language.NewMatcher([]language.Tag{language.English, language.Hungarian})

//go:embed locale/hu.json
var hungarianJSON []byte

var hungarianCatalog = func() map[string]string {
	var catalog map[string]string
	if err := json.Unmarshal(hungarianJSON, &catalog); err != nil {
		panic(err)
	}
	return catalog
}()

func SelectLanguage(accept string) Language {
	if _, index := language.MatchStrings(languageMatcher, accept); index == 1 {
		return Hungarian
	}
	return ""
}

func (l Language) Tag() string {
	if l == Hungarian {
		return "hu"
	}
	return "en"
}

func (l Language) T(source string, args ...any) string {
	if l == Hungarian {
		if translated := hungarianCatalog[source]; translated != "" {
			source = translated
		}
	}
	if len(args) == 0 {
		return source
	}
	return fmt.Sprintf(source, args...)
}

func (l Language) Date(t time.Time) string {
	if l == Hungarian {
		return t.UTC().Format("2006. 01. 02.")
	}
	return t.UTC().Format("2006-01-02")
}

func (l Language) DateTime(t time.Time) string {
	return l.Date(t) + t.UTC().Format(" 15:04:05")
}

func (l Language) LinkExpiry(t time.Time) string {
	if l == Hungarian {
		return l.DateTime(t) + " UTC"
	}
	return t.UTC().Format(time.RFC1123)
}
