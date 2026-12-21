package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// monthLookup maps English, Spanish, Portuguese, French, German, and Italian month names
// and common 3-letter abbreviations to month numbers 1..12.
var monthLookup = map[string]int{
	// English
	"january": 1, "jan": 1,
	"february": 2, "feb": 2,
	"march": 3, "mar": 3,
	"april": 4, "apr": 4,
	"may":  5,
	"june": 6, "jun": 6,
	"july": 7, "jul": 7,
	"august": 8, "aug": 8,
	"september": 9, "sep": 9, "sept": 9,
	"october": 10, "oct": 10,
	"november": 11, "nov": 11,
	"december": 12, "dec": 12,
	// Spanish
	"enero": 1, "ene": 1,
	"febrero": 2,
	"marzo":   3,
	"abril":   4, "abr": 4,
	"mayo":  5,
	"junio": 6,
	"julio": 7,
	"agosto": 8, "ago": 8,
	"septiembre": 9, "setiembre": 9,
	"octubre":   10,
	"noviembre": 11,
	"diciembre": 12, "dic": 12,
	// Portuguese
	"janeiro":   1,
	"fevereiro": 2, "fev": 2,
	"marco": 3, "março": 3,
	"maio":  5, "mai": 5,
	"junho": 6,
	"julho": 7,
	"setembro": 9, "set": 9,
	"outubro": 10, "out": 10,
	"novembro": 11,
	"dezembro": 12, "dez": 12,
	// French / German / Italian common forms
	"janvier": 1, "fevrier": 2, "février": 2, "mars": 3, "avril": 4, "juin": 6, "juillet": 7,
	"aout": 8, "août": 8, "septembre": 9, "octobre": 10, "novembre": 11, "decembre": 12, "décembre": 12,
	"januar": 1, "februar": 2, "marz": 3, "märz": 3, "juni": 6, "juli": 7, "oktober": 10, "okt": 10, "dezember": 12,
	"gennaio": 1, "febbraio": 2, "aprile": 4, "maggio": 5, "giugno": 6, "luglio": 7, "settembre": 9, "ottobre": 10, "dicembre": 12,
}

var (
	// e.g. "December 27, 2013", "February 4 2013"
	reMonthDayYear = regexp.MustCompile(`(?i)\b([[:alpha:]]+)\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})\b`)
	// e.g. "27 December 2013", "4 Feb 2013"
	reDayMonthYear = regexp.MustCompile(`(?i)\b(\d{1,2})(?:st|nd|rd|th)?\s+([[:alpha:]]+)\.?,?\s+(\d{4})\b`)
	// e.g. "May 2026", "March - April 2015", "December 2014 - January 2015", "Mayo 2014", "Maio 2014"
	reMonthYear4 = regexp.MustCompile(`(?i)\b([[:alpha:]]+)\.?(?:\s*[-/]\s*[[:alpha:]]+\.?)?\s+(\d{4})\b`)
	// e.g. "Dec-13-jan-14", "Mar-14", "Jan/14"
	reMonthYear2 = regexp.MustCompile(`(?i)\b([[:alpha:]]+)[-/](\d{2})\b`)
	// e.g. "Jan-Feb-14", "May/Jun-20"
	reMonthRangeYear2 = regexp.MustCompile(`(?i)\b([[:alpha:]]+)[-/]([[:alpha:]]+)[-/](\d{2})\b`)
	// Seasonal names like "Winter 2020", "Fall 2019", "Summer 2019", "Spring 2014"
	reSeasonWord = regexp.MustCompile(`(?i)\b(spring|summer|fall|autumn|winter|holiday)\b`)
)

// formatIssueFilename returns a naturally chronologically sortable PDF filename:
//   - Monthly / bi-monthly / seasonal: "<Title> - YYYY-MM - <Issue Name>.pdf"
//   - Day-dated / numbered / special:  "<Title> - YYYY-MM-DD - <Issue Name>.pdf"
//   - Fallback if no date available:   "<Title> - <Issue Name>.pdf"
func formatIssueFilename(issue LibraryIssue) string {
	pubName := RemoveBadCharacters(issue.Publication.Name)
	issueName := RemoveBadCharacters(issue.Name)

	datePrefix := issueDatePrefix(issue)
	if datePrefix == "" || strings.HasPrefix(issueName, datePrefix) {
		return pubName + " - " + issueName + ".pdf"
	}
	return fmt.Sprintf("%s - %s - %s.pdf", pubName, datePrefix, issueName)
}

func legacyIssueFilename(issue LibraryIssue) string {
	pubName := RemoveBadCharacters(issue.Publication.Name)
	issueName := RemoveBadCharacters(issue.Name)
	return pubName + " - " + issueName + ".pdf"
}

// issueDatePrefix derives an ISO-8601 sortable prefix (YYYY-MM or YYYY-MM-DD) for an issue.
// It prefers a date parsed from issue.Name so cover months like "January 2026" sort as
// 2026-01 even when Zinio's on-sale cover_date is in late December 2025.
func issueDatePrefix(issue LibraryIssue) string {
	name := strings.TrimSpace(issue.Name)

	if prefix := parseDatePrefixFromName(name); prefix != "" {
		return prefix
	}

	// Fall back to cover_date, then publish_date from Zinio metadata.
	for _, rawDate := range []string{issue.CoverDate, issue.PublishDate} {
		t, ok := parseZinioTimestamp(rawDate)
		if !ok {
			continue
		}
		// Seasonal issues (e.g. "Winter 2020", "Fall 2019") read cleanest as YYYY-MM.
		if reSeasonWord.MatchString(name) {
			return t.Format("2006-01")
		}
		// Numbered/special issues (e.g. "Issue 8", "#294") use YYYY-MM-DD so multiple
		// issues within the same month still sort strictly chronologically.
		return t.Format("2006-01-02")
	}

	return ""
}

func parseDatePrefixFromName(name string) string {
	if name == "" {
		return ""
	}

	// 1. Full day-month-year or month-day-year -> YYYY-MM-DD
	if m := reMonthDayYear.FindStringSubmatch(name); len(m) == 4 {
		if mon, ok := lookupMonth(m[1]); ok {
			day, _ := strconv.Atoi(m[2])
			year, _ := strconv.Atoi(m[3])
			if isValidDate(year, mon, day) {
				return fmt.Sprintf("%04d-%02d-%02d", year, mon, day)
			}
		}
	}
	if m := reDayMonthYear.FindStringSubmatch(name); len(m) == 4 {
		if mon, ok := lookupMonth(m[2]); ok {
			day, _ := strconv.Atoi(m[1])
			year, _ := strconv.Atoi(m[3])
			if isValidDate(year, mon, day) {
				return fmt.Sprintf("%04d-%02d-%02d", year, mon, day)
			}
		}
	}

	// 2. Month (or Month - Month) + 4-digit year -> YYYY-MM
	for _, m := range reMonthYear4.FindAllStringSubmatch(name, -1) {
		if mon, ok := lookupMonth(m[1]); ok {
			year, _ := strconv.Atoi(m[2])
			if year >= 1900 && year <= 2100 {
				return fmt.Sprintf("%04d-%02d", year, mon)
			}
		}
	}

	// 3. Abbreviated month range + 2-digit year, e.g. "Jan-Feb-14" -> 2014-01
	if m := reMonthRangeYear2.FindStringSubmatch(name); len(m) == 4 {
		if mon1, ok1 := lookupMonth(m[1]); ok1 {
			if _, ok2 := lookupMonth(m[2]); ok2 {
				yy, _ := strconv.Atoi(m[3])
				return fmt.Sprintf("%04d-%02d", expandTwoDigitYear(yy), mon1)
			}
		}
	}

	// 4. Abbreviated month + 2-digit year, e.g. "Mar-14", "Dec-13-jan-14" -> 2014-03 / 2013-12
	for _, m := range reMonthYear2.FindAllStringSubmatch(name, -1) {
		if mon, ok := lookupMonth(m[1]); ok {
			yy, _ := strconv.Atoi(m[2])
			return fmt.Sprintf("%04d-%02d", expandTwoDigitYear(yy), mon)
		}
	}

	return ""
}

func lookupMonth(token string) (int, bool) {
	m, ok := monthLookup[strings.ToLower(strings.TrimSpace(token))]
	return m, ok
}

func expandTwoDigitYear(yy int) int {
	if yy >= 70 {
		return 1900 + yy
	}
	return 2000 + yy
}

func isValidDate(year, month, day int) bool {
	if year < 1900 || year > 2100 || month < 1 || month > 12 || day < 1 || day > 31 {
		return false
	}
	t := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	return t.Year() == year && int(t.Month()) == month && t.Day() == day
}

func parseZinioTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		"2006-01-02T15:04:05-0700",
		time.RFC3339,
		"2006-01-02T15:04:05Z",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
