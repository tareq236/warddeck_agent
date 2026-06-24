package shared

import "testing"

func TestIsBlocked(t *testing.T) {
	blocked := []string{
		"rm -rf /",
		"rm -rf /*",
		"rm -fr ~",
		"rm --no-preserve-root -rf /etc",
		"sudo rm -r -f /",
		"mkfs.ext4 /dev/sda1",
		"dd if=/dev/zero of=/dev/sda bs=1M",
		"cat /dev/zero > /dev/sda",
		":(){ :|:& };:",
		"ls ; rm -rf /", // compound: catastrophic part still caught
	}
	for _, cmd := range blocked {
		if ok, _ := IsBlocked(cmd); !ok {
			t.Errorf("expected %q to be blocked", cmd)
		}
	}

	allowed := []string{
		"df -h",
		"rm -rf ./build/tmp",
		"ls -la /var/log",
		"systemctl restart nginx",
		"dd if=/dev/zero of=/tmp/file bs=1M count=1",
	}
	for _, cmd := range allowed {
		if ok, reason := IsBlocked(cmd); ok {
			t.Errorf("expected %q to be allowed, blocked: %s", cmd, reason)
		}
	}
}
