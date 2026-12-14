package apis_test

import (
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/subscriptions"
)

// A subscription whose expand names an unknown relation still gets the event:
// the expand errors are logged, the record is delivered unexpanded.
func TestRealtimeBroadcastSurvivesExpandErrors(t *testing.T) {
	app := covApp(t)
	covMux(t, app) // binds the realtime broadcast hooks

	supers, err := app.FindAllRecords(core.CollectionNameSuperusers)
	if err != nil || len(supers) == 0 {
		t.Fatalf("no superuser: %v", err)
	}

	topic := "users/*?options=" + url.QueryEscape(`{"query":{"expand":"noSuchRelation"}}`)

	c := subscriptions.NewDefaultClient()
	c.Set(apis.RealtimeClientAuthKey, supers[0])
	c.Subscribe(topic)
	app.SubscriptionsBroker().Register(c)

	user, err := app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatal(err)
	}

	user.Set("verified", !user.Verified())

	if err := app.Save(user); err != nil {
		t.Fatal(err)
	}

	select {
	case msg := <-c.Channel():
		var got struct {
			Action string         `json:"action"`
			Record map[string]any `json:"record"`
		}

		if err := json.Unmarshal(msg.Data, &got); err != nil {
			t.Fatal(err)
		}

		if got.Action != "update" || got.Record["id"] != user.Id {
			t.Fatalf("unexpected event: %s", msg.Data)
		}

		if _, has := got.Record["expand"]; has {
			t.Fatalf("an unresolvable expand must not appear: %s", msg.Data)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the event was never delivered")
	}
}

// The pastoral guard only inspects pastoral collections: the message of any
// other topic goes through untouched.
func TestPastoralRealtimeGuardPassesOtherTopics(t *testing.T) {
	app := covApp(t)
	covMux(t, app) // binds the router hooks

	for _, name := range []string{"users/abc", "users/*?options=%7B%7D", "notacollection", ""} {
		delivered := false
		e := &core.RealtimeMessageEvent{
			RequestEvent: &core.RequestEvent{App: app},
			Message:      &subscriptions.Message{Name: name, Data: []byte(`{"action":"update","record":{"sealed":true}}`)},
		}

		if err := app.OnRealtimeMessageSend().Trigger(e, func(*core.RealtimeMessageEvent) error {
			delivered = true

			return nil
		}); err != nil {
			t.Fatalf("%q: %v", name, err)
		}

		if !delivered {
			t.Errorf("topic %q was withheld", name)
		}
	}
}
