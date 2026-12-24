package agent

import "testing"

// M6 stream X (X2): Q17, pmset's system sleep timer.
func TestMAC_ParsePmsetSleep(t *testing.T) {
	for _, c := range []struct {
		out    string
		sleeps bool
		err    bool
	}{
		{"System-wide power settings:\nCurrently in use:\n standby              1\n sleep                1 (sleep prevented by sharingd)\n displaysleep         10\n disksleep            10\n", true, false},
		{"Currently in use:\n displaysleep         10\n sleep                0\n", false, false},
		{"Currently in use:\n displaysleep         10\n", false, true},
		{" sleep x\n", false, true},
	} {
		_, sleeps, err := parsePmsetSleep(c.out)
		if sleeps != c.sleeps || (err != nil) != c.err {
			t.Errorf("%q: sleeps %v err %v", c.out, sleeps, err)
		}
	}
}
