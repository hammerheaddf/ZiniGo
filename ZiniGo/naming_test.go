package main

import (
	"sort"
	"testing"
)

func TestFormatIssueFilename(t *testing.T) {
	cases := []struct {
		name  string
		issue LibraryIssue
		want  string
	}{
		{
			name: "monthly issue prefers cover month from name over early on-sale cover_date",
			issue: LibraryIssue{
				Name:        "January 2026",
				CoverDate:   "2025-12-25T10:00:00+0000",
				PublishDate: "2025-12-25T10:00:00+0000",
				Publication: LibraryPub{Name: "Hustler"},
			},
			want: "Hustler - 2026-01 - January 2026.pdf",
		},
		{
			name: "standard monthly issue",
			issue: LibraryIssue{
				Name:        "May 2026",
				CoverDate:   "2026-04-23T10:00:00+0000",
				Publication: LibraryPub{Name: "Hustler"},
			},
			want: "Hustler - 2026-05 - May 2026.pdf",
		},
		{
			name: "bi-monthly full month range",
			issue: LibraryIssue{
				Name:        "March - April 2015",
				CoverDate:   "2015-03-01T16:48:51+0000",
				Publication: LibraryPub{Name: "VOLOGLAM"},
			},
			want: "VOLOGLAM - 2015-03 - March - April 2015.pdf",
		},
		{
			name: "bi-monthly cross-year full range",
			issue: LibraryIssue{
				Name:        "December 2014 - January 2015",
				CoverDate:   "2014-12-02T04:00:00+0000",
				Publication: LibraryPub{Name: "Inc. Magazine"},
			},
			want: "Inc. Magazine - 2014-12 - December 2014 - January 2015.pdf",
		},
		{
			name: "abbreviated month and 2-digit year",
			issue: LibraryIssue{
				Name:        "Mar-14",
				CoverDate:   "2014-02-19T10:30:00+0000",
				Publication: LibraryPub{Name: "WIRED"},
			},
			want: "WIRED - 2014-03 - Mar-14.pdf",
		},
		{
			name: "abbreviated month range and 2-digit year",
			issue: LibraryIssue{
				Name:        "Jan-Feb-14",
				CoverDate:   "2014-01-01T20:29:14+0000",
				Publication: LibraryPub{Name: "Maxim"},
			},
			want: "Maxim - 2014-01 - Jan-Feb-14.pdf",
		},
		{
			name: "abbreviated cross-year range",
			issue: LibraryIssue{
				Name:        "Dec-13-jan-14",
				CoverDate:   "2013-11-29T09:00:00+0000",
				Publication: LibraryPub{Name: "Inc. Magazine"},
			},
			want: "Inc. Magazine - 2013-12 - Dec-13-jan-14.pdf",
		},
		{
			name: "spanish month name",
			issue: LibraryIssue{
				Name:        "Mayo 2014",
				CoverDate:   "2014-05-15T04:00:00+0000",
				Publication: LibraryPub{Name: "VOLO Magazine"},
			},
			want: "VOLO Magazine - 2014-05 - Mayo 2014.pdf",
		},
		{
			name: "portuguese month name",
			issue: LibraryIssue{
				Name:        "Maio 2014",
				CoverDate:   "2014-04-30T05:40:00+0000",
				Publication: LibraryPub{Name: "The Red Bulletin Brasil"},
			},
			want: "The Red Bulletin Brasil - 2014-05 - Maio 2014.pdf",
		},
		{
			name: "weekly issue with day uses YYYY-MM-DD",
			issue: LibraryIssue{
				Name:        "December 27, 2013",
				CoverDate:   "2013-12-19T04:05:00+0000",
				Publication: LibraryPub{Name: "Nuts"},
			},
			want: "Nuts - 2013-12-27 - December 27, 2013.pdf",
		},
		{
			name: "weekly issue single-digit day",
			issue: LibraryIssue{
				Name:        "February 4, 2013",
				CoverDate:   "2013-02-04T00:00:00+0000",
				Publication: LibraryPub{Name: "ESPN The Magazine"},
			},
			want: "ESPN The Magazine - 2013-02-04 - February 4, 2013.pdf",
		},
		{
			name: "seasonal issue falls back to cover_date YYYY-MM",
			issue: LibraryIssue{
				Name:        "Winter 2020",
				CoverDate:   "2020-01-01T06:03:18+0000",
				Publication: LibraryPub{Name: "Playboy Magazine"},
			},
			want: "Playboy Magazine - 2020-01 - Winter 2020.pdf",
		},
		{
			name: "numbered issue falls back to cover_date YYYY-MM-DD",
			issue: LibraryIssue{
				Name:        "Issue 8",
				CoverDate:   "2025-12-15T15:00:29+0000",
				PublishDate: "2025-12-20T00:00:00+0000",
				Publication: LibraryPub{Name: "Black & White Photography The Complete Manual"},
			},
			want: "Black & White Photography The Complete Manual - 2025-12-15 - Issue 8.pdf",
		},
		{
			name: "hash-numbered weekly falls back to cover_date YYYY-MM-DD",
			issue: LibraryIssue{
				Name:        "#294",
				CoverDate:   "2017-06-16T04:53:29+0000",
				Publication: LibraryPub{Name: "AppleMagazine"},
			},
			want: "AppleMagazine - 2017-06-16 - #294.pdf",
		},
		{
			name: "no date anywhere falls back to legacy format",
			issue: LibraryIssue{
				Name:        "Special Edition",
				Publication: LibraryPub{Name: "Test Mag"},
			},
			want: "Test Mag - Special Edition.pdf",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatIssueFilename(tc.issue); got != tc.want {
				t.Errorf("formatIssueFilename() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestChronologicalSortingOrder(t *testing.T) {
	issues := []LibraryIssue{
		{Name: "May 2026", CoverDate: "2026-04-23T10:00:00+0000", Publication: LibraryPub{Name: "Hustler"}},
		{Name: "February 2026", CoverDate: "2026-01-22T10:00:00+0000", Publication: LibraryPub{Name: "Hustler"}},
		{Name: "December 2025", CoverDate: "2025-11-27T10:00:00+0000", Publication: LibraryPub{Name: "Hustler"}},
		{Name: "January 2026", CoverDate: "2025-12-25T10:00:00+0000", Publication: LibraryPub{Name: "Hustler"}},
		{Name: "April 2026", CoverDate: "2026-03-26T10:00:00+0000", Publication: LibraryPub{Name: "Hustler"}},
		{Name: "March 2026", CoverDate: "2026-02-26T10:00:00+0000", Publication: LibraryPub{Name: "Hustler"}},
	}

	names := make([]string, len(issues))
	for i, iss := range issues {
		names[i] = formatIssueFilename(iss)
	}
	sort.Strings(names)

	want := []string{
		"Hustler - 2025-12 - December 2025.pdf",
		"Hustler - 2026-01 - January 2026.pdf",
		"Hustler - 2026-02 - February 2026.pdf",
		"Hustler - 2026-03 - March 2026.pdf",
		"Hustler - 2026-04 - April 2026.pdf",
		"Hustler - 2026-05 - May 2026.pdf",
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("sorted[%d] = %q, want %q (full=%v)", i, names[i], want[i], names)
		}
	}
}
