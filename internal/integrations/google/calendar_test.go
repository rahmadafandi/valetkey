package google

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

const (
	teamCal  = "team@group.calendar.google.com"
	teamPath = "/calendar/calendars/" + teamCal + "/events"
	standup  = `{"id":"ev1","summary":"Standup","htmlLink":"https://calendar.google.com/event?eid=ev1",` +
		`"start":{"dateTime":"2026-12-30T09:00:00+07:00"},"end":{"dateTime":"2026-12-30T09:15:00+07:00"},` +
		`"location":"Room 2","description":"Daily sync","hangoutLink":"https://meet.google.com/abc",` +
		`"attendees":[{"email":"ana@example.com","responseStatus":"accepted"},{"email":"budi@example.com","responseStatus":"needsAction"}]}`
)

// calendar is a fake that answers every Calendar request with answer.
func calendar(t *testing.T, answer string) (*fake, *Google) {
	f, g := newFake(t)
	g.now = func() time.Time { return time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC) }
	f.write = func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(answer)) }
	return f, g
}

func TestCalendarScope(t *testing.T) {
	_, g := newFake(t)
	got, err := g.ParseScope([]byte(`["calendar:primary","calendar:` + teamCal + `","1AbC_dEf-GhIjKlMnOp"]`))
	if list, _ := got.([]string); err != nil || strings.Join(list, ",") != "calendar:primary,calendar:"+teamCal+",1AbC_dEf-GhIjKlMnOp" {
		t.Errorf("scope: %v %v", got, err)
	}
	if _, err := g.ParseScope([]byte(`"calendar:"`)); err == nil {
		t.Error("a calendar entry without an ID was accepted")
	}
}

func TestCalendarList(t *testing.T) {
	f, g := calendar(t, `{"items":[{"id":"me@example.com","summary":"Me","primary":true,"accessRole":"owner","timeZone":"Asia/Jakarta"},`+
		`{"id":"`+teamCal+`","summary":"Team","accessRole":"writer","timeZone":"Asia/Jakarta"}]}`)

	out, err := runTool(t, g, context.Background(), "google_calendar_list_read", nil)
	if err != nil {
		t.Fatal(err)
	}
	has(t, "list", out, "Me — primary — owner — Asia/Jakarta — id me@example.com", "Team — writer — Asia/Jakarta — id "+teamCal)
	if f.calls["/calendar/users/me/calendarList"] != 1 {
		t.Errorf("calls: %v", f.calls)
	}

	// A limited token sees only the calendars its scope names.
	out, err = runTool(t, g, scoped("calendar:primary"), "google_calendar_list_read", nil)
	if err != nil || !strings.Contains(out, "Me — primary") || strings.Contains(out, "Team") {
		t.Errorf("scoped to primary: %q %v", out, err)
	}
	if out, err := runTool(t, g, scoped(folderA), "google_calendar_list_read", nil); err != nil || strings.Contains(out, "Team") || strings.Contains(out, "Me —") {
		t.Errorf("scoped to a folder: %q %v", out, err)
	}
}

func TestCalendarEventsRead(t *testing.T) {
	f, g := calendar(t, `{"timeZone":"Asia/Jakarta","items":[`+standup+`,{"id":"ev2","summary":"Offsite","start":{"date":"2026-12-31"},"end":{"date":"2027-01-01"}}]}`)

	out, err := runTool(t, g, scoped("calendar:"+teamCal), "google_calendar_events_read", map[string]any{"calendar": teamCal, "query": "sync"})
	if err != nil {
		t.Fatal(err)
	}
	has(t, "events", out, "times in Asia/Jakarta", "2026-12-30T09:00:00+07:00 to 2026-12-30T09:15:00+07:00 — Standup — id ev1",
		"Room 2", "https://meet.google.com/abc", "ana@example.com (accepted)", "2026-12-31 to 2027-01-01 (all day) — Offsite — id ev2")
	// Without from and to: the seven days from now.
	has(t, "events query", f.queries[teamPath], "singleEvents=true", "orderBy=startTime", "q=sync", "maxResults=50",
		"timeMin=2026-12-30T01%3A00%3A00Z", "timeMax=2027-01-06T01%3A00%3A00Z")

	// One event, in full.
	f.write = func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(standup)) }
	out, err = runTool(t, g, context.Background(), "google_calendar_events_read", map[string]any{"calendar": teamCal, "event": "ev1"})
	if err != nil || f.calls[teamPath+"/ev1"] != 1 {
		t.Fatalf("one event: %v %v", err, f.calls)
	}
	has(t, "one event", out, "Standup", "Daily sync")

	f.calls = map[string]int{}
	for name, ctx := range map[string]context.Context{"another calendar": scoped("calendar:primary"), "folders only": scoped(folderA)} {
		if _, err := runTool(t, g, ctx, "google_calendar_events_read", map[string]any{"calendar": teamCal}); !tools.IsRefusal(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Without calendar it is the primary one, which the whole-account scope and a primary entry both reach.
	for _, ctx := range []context.Context{scoped("*"), scoped("calendar:primary")} {
		if _, err := runTool(t, g, ctx, "google_calendar_events_read", nil); err != nil {
			t.Errorf("primary: %v", err)
		}
	}
	if len(f.calls) != 1 || f.calls["/calendar/calendars/primary/events"] != 2 {
		t.Errorf("calls: %v", f.calls)
	}
	for name, args := range map[string]map[string]any{
		"bad from":       {"from": "tomorrow"},
		"to before from": {"from": "2026-12-30T10:00:00Z", "to": "2026-12-30T09:00:00Z"},
		"limit":          {"limit": 500},
	} {
		if _, err := runTool(t, g, context.Background(), "google_calendar_events_read", args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCalendarFreeBusy(t *testing.T) {
	f, g := calendar(t, `{"calendars":{"ana@example.com":{"busy":[{"start":"2026-12-30T02:00:00Z","end":"2026-12-30T03:00:00Z"}]},`+
		`"budi@example.com":{"busy":[]},"x@example.com":{"errors":[{"reason":"notFound"}]}}}`)
	args := map[string]any{"calendars": []string{"ana@example.com", "budi@example.com", "x@example.com"}, "from": "2026-12-30T00:00:00Z", "to": "2026-12-31T00:00:00Z"}

	out, err := runTool(t, g, context.Background(), "google_calendar_freebusy_read", args)
	if err != nil {
		t.Fatal(err)
	}
	has(t, "freebusy", out, "ana@example.com: busy 2026-12-30T02:00:00Z to 2026-12-30T03:00:00Z", "budi@example.com: free", "x@example.com: cannot be read (notFound)")
	has(t, "freebusy body", f.bodies["/calendar/freeBusy"], "POST application/json", `"timeMin":"2026-12-30T00:00:00Z"`, `"items":[{"id":"ana@example.com"},{"id":"budi@example.com"},{"id":"x@example.com"}]`)

	f.calls = map[string]int{}
	if _, err := runTool(t, g, scoped("calendar:ana@example.com"), "google_calendar_freebusy_read", args); !tools.IsRefusal(err) || len(f.calls) != 0 {
		t.Errorf("outside the scope: %v %v", err, f.calls)
	}
	if _, err := runTool(t, g, context.Background(), "google_calendar_freebusy_read", map[string]any{"calendars": []string{"ana@example.com"}}); err == nil {
		t.Error("no from and to: accepted")
	}
}

func TestCalendarEventCreate(t *testing.T) {
	f, g := calendar(t, standup)
	ctx := scoped("calendar:" + teamCal)
	args := map[string]any{
		"calendar": teamCal, "title": "Standup", "start": "2026-12-30T09:00:00+07:00", "end": "2026-12-30T09:15:00+07:00",
		"description": "Daily sync", "location": "Room 2", "attendees": []string{"ana@example.com"},
	}
	out, err := runTool(t, g, ctx, "google_calendar_event_create", args)
	if err != nil || !strings.HasPrefix(out, "created ") {
		t.Fatalf("create: %q %v", out, err)
	}
	has(t, "create", out, "Standup — id ev1", "no invitation was sent")
	has(t, "create body", f.bodies[teamPath], "POST application/json", `"summary":"Standup"`, `"start":{"dateTime":"2026-12-30T09:00:00+07:00"}`,
		`"end":{"dateTime":"2026-12-30T09:15:00+07:00"}`, `"attendees":[{"email":"ana@example.com"}]`, `"location":"Room 2"`)
	// Nobody is mailed unless the caller asks.
	if q := f.queries[teamPath]; !strings.Contains(q, "sendUpdates=none") || strings.Contains(q, "conferenceDataVersion") {
		t.Errorf("query: %s", q)
	}

	args["notify"], args["meet"] = true, true
	if out, err := runTool(t, g, ctx, "google_calendar_event_create", args); err != nil || strings.Contains(out, "no invitation") {
		t.Errorf("notify: %q %v", out, err)
	}
	has(t, "notify query", f.queries[teamPath], "sendUpdates=all", "conferenceDataVersion=1")
	has(t, "meet body", f.bodies[teamPath], `"conferenceSolutionKey":{"type":"hangoutsMeet"}`)

	if _, err := runTool(t, g, ctx, "google_calendar_event_create", map[string]any{"calendar": teamCal, "title": "Offsite", "start": "2026-12-31", "end": "2027-01-01"}); err != nil {
		t.Errorf("all day: %v", err)
	}
	has(t, "all day body", f.bodies[teamPath], `"start":{"date":"2026-12-31"}`, `"end":{"date":"2027-01-01"}`)

	f.calls = map[string]int{}
	for name, change := range map[string]map[string]any{
		"no title":         {"title": " "},
		"mixed times":      {"start": "2026-12-31"},
		"end before start": {"end": "2026-12-30T08:00:00+07:00"},
		"no offset":        {"start": "2026-12-30T09:00:00", "end": "2026-12-30T10:00:00"},
		"not an address":   {"attendees": []string{"ana"}},
		"another calendar": {"calendar": "primary"},
	} {
		bad := map[string]any{"calendar": teamCal, "title": "x", "start": "2026-12-30T09:00:00+07:00", "end": "2026-12-30T09:15:00+07:00"}
		for k, v := range change {
			bad[k] = v
		}
		if _, err := runTool(t, g, ctx, "google_calendar_event_create", bad); err == nil {
			t.Errorf("%s: created", name)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("a refused create reached Google: %v", f.calls)
	}
}

func TestCalendarEventUpdate(t *testing.T) {
	f, g := calendar(t, standup)
	ctx := scoped("calendar:" + teamCal)
	path := teamPath + "/ev1"

	out, err := runTool(t, g, ctx, "google_calendar_event_update", map[string]any{
		"calendar": teamCal, "event": "ev1", "title": "Daily", "start": "2026-12-30T10:00:00+07:00", "end": "2026-12-30T10:15:00+07:00",
	})
	if err != nil || !strings.HasPrefix(out, "updated ") {
		t.Fatalf("update: %q %v", out, err)
	}
	has(t, "update body", f.bodies[path], "PATCH application/json", `"summary":"Daily"`, `"start":{"dateTime":"2026-12-30T10:00:00+07:00"}`)
	if strings.Contains(f.bodies[path], "attendees") || strings.Contains(f.bodies[path], "description") || !strings.Contains(f.queries[path], "sendUpdates=none") {
		t.Errorf("update sent more than was asked: %s ? %s", f.bodies[path], f.queries[path])
	}

	// The guest list changes around the people already on it, whose answers stay.
	_, err = runTool(t, g, ctx, "google_calendar_event_update", map[string]any{
		"calendar": teamCal, "event": "ev1", "add_attendees": []string{"cici@example.com", "ANA@example.com"}, "remove_attendees": []string{"budi@example.com"}, "notify": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	has(t, "guests", f.bodies[path], `"attendees":[{"email":"ana@example.com","responseStatus":"accepted"},{"email":"cici@example.com"}]`)
	has(t, "guests query", f.queries[path], "sendUpdates=all")

	f.calls = map[string]int{}
	for name, args := range map[string]map[string]any{
		"nothing to change": {"calendar": teamCal, "event": "ev1"},
		"start alone":       {"calendar": teamCal, "event": "ev1", "start": "2026-12-30T10:00:00+07:00"},
		"no event":          {"calendar": teamCal, "title": "x"},
		"another calendar":  {"event": "ev1", "title": "x"},
	} {
		if _, err := runTool(t, g, ctx, "google_calendar_event_update", args); err == nil {
			t.Errorf("%s: updated", name)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("a refused update reached Google: %v", f.calls)
	}
}

func TestCalendarEventDelete(t *testing.T) {
	f, g := calendar(t, standup)
	path := teamPath + "/ev1"

	out, err := runTool(t, g, scoped("calendar:"+teamCal), "google_calendar_event_delete", map[string]any{"calendar": teamCal, "event": "ev1"})
	if err != nil || !strings.HasPrefix(out, "deleted ") || !strings.Contains(out, "Standup") {
		t.Fatalf("delete: %q %v", out, err)
	}
	if !strings.HasPrefix(f.bodies[path], "DELETE ") || !strings.Contains(f.queries[path], "sendUpdates=none") {
		t.Errorf("delete: %q ? %s", f.bodies[path], f.queries[path])
	}

	f.calls = map[string]int{}
	if _, err := runTool(t, g, scoped("calendar:primary"), "google_calendar_event_delete", map[string]any{"calendar": teamCal, "event": "ev1"}); !tools.IsRefusal(err) || len(f.calls) != 0 {
		t.Errorf("outside the scope: %v %v", err, f.calls)
	}
}
