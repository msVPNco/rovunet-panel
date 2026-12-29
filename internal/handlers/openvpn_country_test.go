package handlers

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/geocountry"
	"github.com/msVPNco/rovunet-panel/internal/openvpn"
)

func TestPrivateOpenVPNLabelFollowsServer(t *testing.T) {
	c := fixture16(t)
	s := subscriptionStore(t, c)
	u := c.Users[0]
	enroll := func() { ok16(t, userAccessAction(c, discardOutput{}, "openvpn-subscription", u.Username)) }
	enroll()
	initial, frag, found := strings.Cut(s.SubscriptionLink(c, u), "#")
	if !found || frag != "OpenVPN%20TCP" {
		t.Fatal("unexpected default label")
	}
	for _, tc := range []struct{ server, code, label string }{
		{c.ServerID, "US", "🇺🇸 [US] OpenVPN TCP"},
		{c.ServerID, "DE", "🇩🇪 [DE] OpenVPN TCP"},
		{strings.Repeat("ee", 16), "US", "OpenVPN TCP"},
	} {
		ok16(t, geocountry.Save(c.Path(), geocountry.State{Version: 1, ServerID: tc.server, Country: tc.code, Source: "manual", Checked: time.Now()}))
		enroll()
		for _, client := range []string{"android", "windows"} {
			count := 0
			for _, item := range savedSubscription(t, u, client).Items {
				if item.ID != openvpn.SubscriptionID {
					continue
				}
				count++
				body, frag, found := strings.Cut(item.Link, "#")
				label, err := url.PathUnescape(frag)
				if !found || err != nil || body != initial || label != tc.label || strings.ContainsAny(frag, " +") {
					t.Errorf("%s: credential changed or wrong country label for %s", client, tc.code)
				}
			}
			if count != 1 {
				t.Errorf("%s: got %d OpenVPN items", client, count)
			}
		}
		if s.SubscriptionLink(c, c.Users[1]) != "" {
			t.Fatal("cross-account disclosure")
		}
	}
}
