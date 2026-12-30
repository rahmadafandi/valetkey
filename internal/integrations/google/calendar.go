package google

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

// The Calendar scopes: events to read and change, the list of calendars to
// read, and free/busy. None of them shares a calendar or deletes one.
var calendarScopes = []string{
	"https://www.googleapis.com/auth/calendar.events",
	"https://www.googleapis.com/auth/calendar.calendarlist.readonly",
	"https://www.googleapis.com/auth/calendar.freebusy",
}

// calendarPrefix marks a scope entry that names a calendar rather than a Drive file.
const calendarPrefix = "calendar:"

const (
	primaryCalendar = "primary"
	maxEvents       = 250 // Calendar's own page limit
	maxBusy         = 50  // calendars one free/busy call asks about
)

const (
	calendarHelp = `calendar ID, as google_calendar_list_read shows it; without it, "primary", the account's own calendar`
	timeHelp     = `a time with its UTC offset, such as "2026-12-30T09:00:00+07:00"`
	notifyHelp   = "true to email the guests about this; without it nobody is mailed"
)

var emailsSchema = func(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

func (g *Google) calendarTools() []tools.Tool {
	when := map[string]any{
		"start": tools.Str(timeHelp + `, or a date such as "2026-12-30" for an all-day event`),
		"end":   tools.Str("the same kind as start; for an all-day event, the day after its last day"),
	}
	return []tools.Tool{
		{
			Name:        "google_calendar_list_read",
			Description: "List the Google calendars the account can open (read-only): each one's name, access, time zone and ID.",
			Schema:      tools.Object(map[string]any{}),
			Run:         g.calendarList,
		},
		{
			Name: "google_calendar_events_read",
			Description: "Read the events of a Google calendar between two times (read-only), earliest first: time, title, ID, place, " +
				"meeting link and guests. A repeating event shows as its occurrences, each with its own ID. With event, it reads that one " +
				"event in full, description included.",
			Schema: tools.Object(map[string]any{
				"calendar": tools.Str(calendarHelp),
				"from":     tools.Str(timeHelp + "; without it, now"),
				"to":       tools.Str(timeHelp + "; without it, seven days after from"),
				"query":    tools.Str("words to look for in the events' title, description, place and guests"),
				"limit":    tools.Int("most events to return, 1 to 250; default 50"),
				"event":    tools.Str("an event ID, to read that event alone"),
			}),
			Run: g.eventsRead,
		},
		{
			Name: "google_calendar_freebusy_read",
			Description: "Read when people are busy between two times (read-only), to find a slot for a meeting. It shows only the busy " +
				"times of each calendar, not what the events are.",
			Schema: tools.Object(map[string]any{
				"calendars": emailsSchema("calendar IDs, which for a person is their email address; up to 50"),
				"from":      tools.Str(timeHelp),
				"to":        tools.Str(timeHelp),
			}, "calendars", "from", "to"),
			Run: g.freeBusy,
		},
		{
			Name: "google_calendar_event_create",
			Description: "Create an event in a Google calendar. MUTATING. Guests see it on their calendars at once, but nobody is emailed " +
				"unless notify is true.",
			Schema: tools.Object(map[string]any{
				"calendar": tools.Str(calendarHelp), "title": tools.Str("the event's title"),
				"start": when["start"], "end": when["end"],
				"description": tools.Str("the event's description"),
				"location":    tools.Str("where it takes place"),
				"attendees":   emailsSchema("the guests' email addresses"),
				"meet":        map[string]any{"type": "boolean", "description": "true to add a Google Meet link"},
				"notify":      map[string]any{"type": "boolean", "description": notifyHelp},
			}, "title", "start", "end"),
			Destructive: true,
			Run:         g.eventCreate,
		},
		{
			Name: "google_calendar_event_update",
			Description: "Change an event in a Google calendar: only what you give changes. MUTATING. An occurrence's ID changes that " +
				"occurrence alone. Nobody is emailed unless notify is true.",
			Schema: tools.Object(map[string]any{
				"calendar": tools.Str(calendarHelp), "event": tools.Str("the event's ID, as google_calendar_events_read shows it"),
				"title": tools.Str("its new title"),
				"start": when["start"], "end": when["end"],
				"description":      tools.Str("its new description; empty removes it"),
				"location":         tools.Str("its new place; empty removes it"),
				"add_attendees":    emailsSchema("email addresses to add as guests"),
				"remove_attendees": emailsSchema("email addresses to take off the guest list"),
				"notify":           map[string]any{"type": "boolean", "description": notifyHelp},
			}, "event"),
			Destructive: true,
			Run:         g.eventUpdate,
		},
		{
			Name: "google_calendar_event_delete",
			Description: "Delete an event from a Google calendar. MUTATING. It goes from every guest's calendar too; an occurrence's ID " +
				"deletes that occurrence alone. Nobody is emailed unless notify is true. The calendar's trash keeps it for 30 days.",
			Schema: tools.Object(map[string]any{
				"calendar": tools.Str(calendarHelp), "event": tools.Str("the event's ID, as google_calendar_events_read shows it"),
				"notify": map[string]any{"type": "boolean", "description": notifyHelp},
			}, "event"),
			Destructive: true,
			Run:         g.eventDelete,
		},
	}
}

// reaches reports whether the token's scope covers a calendar. A token limited
// to Drive folders reaches no calendar. IDs are compared as written, so
// "primary" and the account's own address are two entries.
func reaches(ctx context.Context, id string) bool {
	s, limited := tools.ScopeOf(ctx)
	if !limited {
		return true
	}
	allowed, _ := s.([]string)
	return slices.Contains(allowed, wholeDrive) || slices.Contains(allowed, calendarPrefix+id)
}

// calendarOf is the calendar a call means, once the token's scope allows it.
func calendarOf(ctx context.Context, tool, id string) (string, error) {
	if id = strings.TrimSpace(id); id == "" {
		id = primaryCalendar
	}
	if !reaches(ctx, id) {
		return "", tools.Refuse(`%s: calendar %s is outside this token's scope; it reaches only the calendars its scope lists as "calendar:<ID>"`, tool, id)
	}
	return id, nil
}

func (g *Google) events(calendar string) string {
	return g.CalendarBase + "/calendars/" + url.PathEscape(calendar) + "/events"
}

type eventTime struct {
	DateTime string `json:"dateTime,omitempty"`
	Date     string `json:"date,omitempty"`
}

type event struct {
	ID          string           `json:"id"`
	Summary     string           `json:"summary"`
	Description string           `json:"description"`
	Location    string           `json:"location"`
	HTMLLink    string           `json:"htmlLink"`
	HangoutLink string           `json:"hangoutLink"`
	Start       eventTime        `json:"start"`
	End         eventTime        `json:"end"`
	Attendees   []map[string]any `json:"attendees"` // whole, so an update sends back what it did not change
}

// text is one event as the tools show it; full adds its description.
func (e event) text(full bool) string {
	span := e.Start.DateTime + " to " + e.End.DateTime
	if e.Start.Date != "" {
		span = e.Start.Date + " to " + e.End.Date + " (all day)"
	}
	title := e.Summary
	if title == "" {
		title = "(no title)"
	}
	s := fmt.Sprintf("%s — %s — id %s — %s", span, title, e.ID, e.HTMLLink)
	if e.Location != "" {
		s += "\n  at " + e.Location
	}
	if e.HangoutLink != "" {
		s += "\n  meet " + e.HangoutLink
	}
	if len(e.Attendees) > 0 {
		guests := make([]string, len(e.Attendees))
		for i, a := range e.Attendees {
			guests[i] = fmt.Sprintf("%v (%v)", a["email"], a["responseStatus"])
		}
		s += "\n  guests " + strings.Join(guests, ", ")
	}
	if full && e.Description != "" {
		s += "\n\n" + e.Description
	}
	return s
}

// instant reads a time that says its own UTC offset.
func instant(tool, name, s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(s))
	if err != nil {
		return t, fmt.Errorf("%s: %s must be %s", tool, name, timeHelp)
	}
	return t, nil
}

// span reads an event's start and end: two times, or two dates for an all-day event.
func span(tool, start, end string) (from, to eventTime, err error) {
	start, end = strings.TrimSpace(start), strings.TrimSpace(end)
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		s, serr := time.Parse(layout, start)
		e, eerr := time.Parse(layout, end)
		switch {
		case serr != nil || eerr != nil:
			continue
		case !e.After(s):
			return from, to, fmt.Errorf("%s: end must be after start", tool)
		case layout == time.DateOnly:
			return eventTime{Date: start}, eventTime{Date: end}, nil
		}
		return eventTime{DateTime: start}, eventTime{DateTime: end}, nil
	}
	return from, to, fmt.Errorf("%s: start and end must both be %s, or both a date such as \"2026-12-30\" for an all-day event", tool, timeHelp)
}

// addresses checks a guest list is made of email addresses.
func addresses(tool string, list []string) error {
	for _, s := range list {
		if a, err := mail.ParseAddress(s); err != nil || a.Address != s {
			return fmt.Errorf("%s: %q is not an email address", tool, s)
		}
	}
	return nil
}

func sendUpdates(notify bool) url.Values {
	if notify {
		return url.Values{"sendUpdates": {"all"}}
	}
	return url.Values{"sendUpdates": {"none"}}
}

func (g *Google) calendarList(ctx context.Context, c tools.Creds, _ json.RawMessage) (string, error) {
	var r struct {
		Items []struct {
			ID, Summary, AccessRole, TimeZone string
			Primary                           bool
		}
		NextPageToken string
	}
	// ponytail: one page of 250; follow nextPageToken if someone has more calendars than that.
	if err := g.send(ctx, c, http.MethodGet, g.CalendarBase+"/users/me/calendarList?maxResults=250", nil, &r); err != nil {
		return "", err
	}
	var lines []string
	for _, it := range r.Items {
		if !reaches(ctx, it.ID) && !(it.Primary && reaches(ctx, primaryCalendar)) {
			continue
		}
		name := it.Summary
		if it.Primary {
			name += " — primary"
		}
		lines = append(lines, fmt.Sprintf("%s — %s — %s — id %s", name, it.AccessRole, it.TimeZone, it.ID))
	}
	if len(lines) == 0 {
		return "No calendar is within reach.", nil
	}
	if r.NextPageToken != "" {
		lines = append(lines, "list stopped at 250 calendars; the account has more")
	}
	return strings.Join(lines, "\n"), nil
}

func (g *Google) eventsRead(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_calendar_events_read"
	var a struct {
		Calendar, From, To, Query, Event string
		Limit                            int
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	from, to := g.now().UTC().Truncate(time.Second), time.Time{}
	var err error
	if a.From != "" {
		if from, err = instant(tool, "from", a.From); err != nil {
			return "", err
		}
	}
	if to = from.AddDate(0, 0, 7); a.To != "" {
		if to, err = instant(tool, "to", a.To); err != nil {
			return "", err
		}
	}
	switch {
	case !to.After(from):
		return "", errors.New(tool + ": to must be after from")
	case a.Limit == 0:
		a.Limit = 50
	case a.Limit < 1 || a.Limit > maxEvents:
		return "", fmt.Errorf("%s: limit must be from 1 to %d", tool, maxEvents)
	}
	cal, err := calendarOf(ctx, tool, a.Calendar)
	if err != nil {
		return "", err
	}
	if a.Event != "" {
		var e event
		if err := g.send(ctx, c, http.MethodGet, g.events(cal)+"/"+url.PathEscape(a.Event), nil, &e); err != nil {
			return "", err
		}
		return e.text(true), nil
	}
	q := url.Values{
		"singleEvents": {"true"}, "orderBy": {"startTime"}, "maxResults": {fmt.Sprint(a.Limit)},
		"timeMin": {from.Format(time.RFC3339)}, "timeMax": {to.Format(time.RFC3339)},
	}
	if a.Query != "" {
		q.Set("q", a.Query)
	}
	var r struct {
		TimeZone      string
		Items         []event
		NextPageToken string
	}
	if err := g.send(ctx, c, http.MethodGet, g.events(cal)+"?"+q.Encode(), nil, &r); err != nil {
		return "", err
	}
	if len(r.Items) == 0 {
		return "No events in that time.", nil
	}
	lines := []string{fmt.Sprintf("calendar %s, times in %s", cal, r.TimeZone)}
	for _, e := range r.Items {
		lines = append(lines, e.text(false))
	}
	if r.NextPageToken != "" {
		lines = append(lines, fmt.Sprintf("stopped at %d events; there are more in that time, so narrow from and to", len(r.Items)))
	}
	return strings.Join(lines, "\n"), nil
}

func (g *Google) freeBusy(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_calendar_freebusy_read"
	var a struct {
		Calendars []string
		From, To  string
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	if len(a.Calendars) == 0 || len(a.Calendars) > maxBusy {
		return "", fmt.Errorf("%s: calendars takes 1 to %d calendar IDs", tool, maxBusy)
	}
	from, err := instant(tool, "from", a.From)
	if err != nil {
		return "", err
	}
	to, err := instant(tool, "to", a.To)
	if err != nil {
		return "", err
	}
	if !to.After(from) {
		return "", errors.New(tool + ": to must be after from")
	}
	items := make([]map[string]string, len(a.Calendars))
	for i, id := range a.Calendars {
		if id, err = calendarOf(ctx, tool, id); err != nil {
			return "", err
		}
		a.Calendars[i], items[i] = id, map[string]string{"id": id}
	}
	var r struct {
		Calendars map[string]struct {
			Busy   []struct{ Start, End string }
			Errors []struct{ Reason string }
		}
	}
	body := map[string]any{"timeMin": from.Format(time.RFC3339), "timeMax": to.Format(time.RFC3339), "items": items}
	if err := g.send(ctx, c, http.MethodPost, g.CalendarBase+"/freeBusy", body, &r); err != nil {
		return "", err
	}
	var lines []string
	for _, id := range a.Calendars {
		cal := r.Calendars[id]
		switch {
		case len(cal.Errors) > 0:
			lines = append(lines, fmt.Sprintf("%s: cannot be read (%s)", id, cal.Errors[0].Reason))
		case len(cal.Busy) == 0:
			lines = append(lines, id+": free")
		}
		for _, b := range cal.Busy {
			lines = append(lines, fmt.Sprintf("%s: busy %s to %s", id, b.Start, b.End))
		}
	}
	return strings.Join(lines, "\n"), nil
}

func (g *Google) eventCreate(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_calendar_event_create"
	var a struct {
		Calendar, Title, Start, End, Description, Location string
		Attendees                                          []string
		Meet, Notify                                       bool
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	if a.Title = strings.TrimSpace(a.Title); a.Title == "" {
		return "", errors.New(tool + ": title is required")
	}
	if err := tooLong(tool, a.Description); err != nil {
		return "", err
	}
	start, end, err := span(tool, a.Start, a.End)
	if err != nil {
		return "", err
	}
	if err := addresses(tool, a.Attendees); err != nil {
		return "", err
	}
	cal, err := calendarOf(ctx, tool, a.Calendar)
	if err != nil {
		return "", err
	}
	body := map[string]any{"summary": a.Title, "start": start, "end": end}
	if a.Description != "" {
		body["description"] = a.Description
	}
	if a.Location != "" {
		body["location"] = a.Location
	}
	if len(a.Attendees) > 0 {
		guests := make([]map[string]any, len(a.Attendees))
		for i, email := range a.Attendees {
			guests[i] = map[string]any{"email": email}
		}
		body["attendees"] = guests
	}
	q := sendUpdates(a.Notify)
	if a.Meet {
		var id [8]byte
		rand.Read(id[:])
		q.Set("conferenceDataVersion", "1")
		body["conferenceData"] = map[string]any{"createRequest": map[string]any{
			"requestId": hex.EncodeToString(id[:]), "conferenceSolutionKey": map[string]any{"type": "hangoutsMeet"},
		}}
	}
	var e event
	if err := g.send(ctx, c, http.MethodPost, g.events(cal)+"?"+q.Encode(), body, &e); err != nil {
		return "", err
	}
	out := "created " + e.text(false)
	if len(a.Attendees) > 0 && !a.Notify {
		out += "\nno invitation was sent; the guests see it on their calendars"
	}
	return out, nil
}

func (g *Google) eventUpdate(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_calendar_event_update"
	var a struct {
		Calendar, Event, Title, Start, End string
		Description, Location              *string
		Add                                []string `json:"add_attendees"`
		Remove                             []string `json:"remove_attendees"`
		Notify                             bool
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	if a.Event == "" {
		return "", errors.New(tool + ": event is required")
	}
	change := map[string]any{}
	if a.Title = strings.TrimSpace(a.Title); a.Title != "" {
		change["summary"] = a.Title
	}
	if a.Description != nil {
		if err := tooLong(tool, *a.Description); err != nil {
			return "", err
		}
		change["description"] = *a.Description
	}
	if a.Location != nil {
		change["location"] = *a.Location
	}
	if a.Start != "" || a.End != "" {
		start, end, err := span(tool, a.Start, a.End)
		if err != nil {
			return "", err
		}
		change["start"], change["end"] = start, end
	}
	if err := addresses(tool, a.Add); err != nil {
		return "", err
	}
	guests := len(a.Add)+len(a.Remove) > 0
	if len(change) == 0 && !guests {
		return "", errors.New(tool + ": give something to change")
	}
	cal, err := calendarOf(ctx, tool, a.Calendar)
	if err != nil {
		return "", err
	}
	to := g.events(cal) + "/" + url.PathEscape(a.Event)
	if guests {
		// A patch replaces the whole guest list, so it is built from the one the event has.
		var now event
		if err := g.send(ctx, c, http.MethodGet, to+"?fields=attendees", nil, &now); err != nil {
			return "", err
		}
		on := func(list []string, email any) bool {
			return slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(s, fmt.Sprint(email)) })
		}
		list := []map[string]any{}
		var have []string
		for _, at := range now.Attendees {
			if !on(a.Remove, at["email"]) {
				list, have = append(list, at), append(have, fmt.Sprint(at["email"]))
			}
		}
		for _, email := range a.Add {
			if !on(have, email) {
				list, have = append(list, map[string]any{"email": email}), append(have, email)
			}
		}
		change["attendees"] = list
	}
	var e event
	if err := g.send(ctx, c, http.MethodPatch, to+"?"+sendUpdates(a.Notify).Encode(), change, &e); err != nil {
		return "", err
	}
	return "updated " + e.text(false), nil
}

func (g *Google) eventDelete(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_calendar_event_delete"
	var a struct {
		Calendar, Event string
		Notify          bool
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	if a.Event == "" {
		return "", errors.New(tool + ": event is required")
	}
	cal, err := calendarOf(ctx, tool, a.Calendar)
	if err != nil {
		return "", err
	}
	to := g.events(cal) + "/" + url.PathEscape(a.Event)
	// Read first, so the answer can say what went.
	var e event
	if err := g.send(ctx, c, http.MethodGet, to, nil, &e); err != nil {
		return "", err
	}
	if err := g.send(ctx, c, http.MethodDelete, to+"?"+sendUpdates(a.Notify).Encode(), nil, nil); err != nil {
		return "", err
	}
	return "deleted " + e.text(false), nil
}
