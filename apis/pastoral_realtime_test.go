package apis_test

import (
	"net/url"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/subscriptions"
)

// Security audit L1: a sealed note never reaches a realtime client other than
// its author, whatever the topic spelling or the fields option.
func TestPastoralRealtimeSealedNoteNeverReachesANonAuthor(t *testing.T) {
	env := newPastoralEnv(t)

	supers, err := env.app.FindAllRecords(core.CollectionNameSuperusers)
	if err != nil || len(supers) == 0 {
		t.Fatalf("the fixture has no superuser, so this test would prove nothing: %v", err)
	}

	super := supers[0]

	author, err := env.app.FindRecordById("users", orgUserID("dave"))
	orgMust(t, err)

	fieldsTopic := pastoralCol + "/*?options=" + url.QueryEscape(`{"query":{"fields":"id,author,body"}}`)
	legacyTopic := pastoralCol + "?options=" + url.QueryEscape(`{}`)

	connect := func(auth *core.Record, topics ...string) *subscriptions.DefaultClient {
		c := subscriptions.NewDefaultClient()
		c.Set(apis.RealtimeClientAuthKey, auth)
		c.Subscribe(topics...)
		env.app.SubscriptionsBroker().Register(c)

		return c
	}

	other := connect(super, fieldsTopic, legacyTopic)
	owner := connect(author, fieldsTopic)

	note, err := env.app.FindRecordById(pastoralCol, env.notes["sealed"])
	orgMust(t, err)

	note.Set("body", "edited by the author")
	orgMust(t, env.app.Save(note))

	select {
	case msg := <-owner.Channel():
		_ = msg
	case <-time.After(3 * time.Second):
		t.Fatal("the author should still receive her own sealed note")
	}

	select {
	case msg := <-other.Channel():
		t.Fatalf("a sealed note reached a non-author: %s %s", msg.Name, msg.Data)
	case <-time.After(500 * time.Millisecond):
	}
}
