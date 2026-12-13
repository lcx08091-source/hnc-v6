package runfs

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestProtectionTimestampContract620(t *testing.T) {
	now := time.Unix(1800000000, 0)
	prefix := fmt.Sprintf("%d\n \t%d \r\n%d\n", now.Unix()-61, now.Unix()-60, now.Unix()+5)
	for _, bad := range []string{"", "0", "-1", "1800000006", "broken", "9223372036854775808", "1\x00", "1\nx"} {
		marks, valid := RecentCrashMarks([]byte(prefix+bad), now)
		if valid != (bad == "") || !slices.Equal(marks, []int64{now.Unix() - 60, now.Unix() + 5}) {
			t.Errorf("tail %q -> %v/%t", bad, marks, valid)
		}
	}
}
