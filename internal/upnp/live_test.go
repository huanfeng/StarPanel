package upnp

import (
	"os"
	"testing"
)

// 只读：读取真实网关的设备描述并定位控制地址，不添加任何映射。
// 设置 UPNP_LIVE_DESC=http://<网关>/rootDesc.xml 时运行。
func TestLiveDescribe(t *testing.T) {
	location := os.Getenv("UPNP_LIVE_DESC")
	if location == "" {
		t.Skip("UPNP_LIVE_DESC not set")
	}
	gw, err := describe(t.Context(), location)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("control=%s service=%s", gw.control, gw.serviceType)
}
