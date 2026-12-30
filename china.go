package edgeway

import (
	"net/netip"
	"strings"
)

// ConnectMode identifies which of the three routing tiers handled a visit:
//   - ModeBypass ("bypass"): China/local/LAN targets connected directly untouched.
//   - ModeBreak ("break"): foreign targets connected directly with DNS/TLS/HTTP evasion.
//   - ModeFallback ("fallback"): targets relayed through a configured Upstream proxy.
type ConnectMode string

const (
	ModeBypass   ConnectMode = "bypass"
	ModeBreak    ConnectMode = "break"
	ModeFallback ConnectMode = "fallback"
)

// defaultChinaDomains lists common mainland China domains and services that
// should be routed directly untouched ("bypass"). Any domain ending in .cn is
// also bypassed unless it explicitly appears in the focus list.
var defaultChinaDomains = []string{
	"baidu.com",
	"bdstatic.com",
	"bdimg.com",
	"bcebos.com",
	"qq.com",
	"gtimg.cn",
	"gtimg.com",
	"wechat.com",
	"weixin.qq.com",
	"tencent.com",
	"myqcloud.com",
	"qpic.cn",
	"qlogo.cn",
	"taobao.com",
	"tmall.com",
	"alicdn.com",
	"alibaba.com",
	"aliyun.com",
	"aliyuncs.com",
	"alipay.com",
	"alipayobjects.com",
	"jd.com",
	"360buyimg.com",
	"163.com",
	"126.com",
	"126.net",
	"netease.com",
	"sina.com",
	"weibo.com",
	"weibocdn.com",
	"bilibili.com",
	"bilivideo.com",
	"hdslb.com",
	"zhihu.com",
	"zhimg.com",
	"douban.com",
	"doubanio.com",
	"csdn.net",
	"gitee.com",
	"bytedance.com",
	"byteimg.com",
	"douyin.com",
	"toutiao.com",
	"feishu.cn",
	"dingtalk.com",
	"meituan.com",
	"dianping.com",
	"ctrip.com",
	"pinduoduo.com",
	"yangkeduo.com",
	"xiaomi.com",
	"mi.com",
	"miui.com",
	"huawei.com",
	"oppo.com",
	"vivo.com",
	"sohu.com",
	"sogou.com",
	"youku.com",
	"iqiyi.com",
	"kuaishou.com",
	"xiaohongshu.com",
	"xhscdn.com",
	"cn.bing.com",
	"iciba.com",
	"youdao.com",
	"jianshu.com",
	"juejin.cn",
	"oschina.net",
	"cnblogs.com",
	"smzdm.com",
	"guancha.cn",
	"thepaper.cn",
	"xinhuanet.com",
	"people.com.cn",
	"cctv.com",
	"12306.cn",
	"gov.cn",
	"edu.cn",
	"ac.cn",
	"apple.com",
	"icloud.com",
	"mzstatic.com",
	"cdn-apple.com",
	// Additional major mainland China app & CDN domains
	"pstatp.com",
	"snssdk.com",
	"amemv.com",
	"ixigua.com",
	"douyincdn.com",
	"douyinpic.com",
	"douyinvod.com",
	"zijieapi.com",
	"toutiaocdn.com",
	"biliapi.net",
	"biliapi.com",
	"acgvideo.com",
	"jdcloud.com",
	"360buy.com",
	"mgtv.com",
	"kugou.com",
	"qcloud.com",
	"cdntips.com",
	"myhuaweicloud.com",
	"hwcdn.net",
	"dbankcdn.com",
	"hicloud.com",
	"mi-img.com",
	"xiaomi.net",
	"ksyun.com",
	"kwimgs.com",
	"kwaicdn.com",
	"ele.me",
	"amap.com",
	"autonavi.com",
	"cainiao.com",
	"1688.com",
	"mmstat.com",
	"tanx.com",
	"cmbchina.com",
	"ximalaya.com",
	"xmcdn.com",
	"deepseek.com",
	"volces.com",
	"volcengine.com",
}

// defaultChinaDomainSet indexes defaultChinaDomains for O(labels) lookup with
// zero per-request heap allocations.
var defaultChinaDomainSet = buildDomainSet(defaultChinaDomains)

func buildDomainSet(domains []string) map[string]struct{} {
	m := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		if n := normalizeDomain(d); n != "" {
			m[n] = struct{}{}
		}
	}
	return m
}

func domainInSet(normHost string, set map[string]struct{}) bool {
	if normHost == "" || len(set) == 0 {
		return false
	}
	for s := normHost; ; {
		if _, ok := set[s]; ok {
			return true
		}
		idx := strings.IndexByte(s, '.')
		if idx < 0 || idx+1 >= len(s) {
			return false
		}
		s = s[idx+1:]
	}
}

// isDirectBypassTarget reports whether host should bypass evasion and upstream
// entirely (Tier 1: private/loopback/local IPs, .cn domains, and known China
// domains, provided host is not explicitly listed in focus).
func isDirectBypassTarget(host string, focus []string) bool {
	if host == "" {
		return false
	}
	if isFocusDomain(host, focus) {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
			return true
		}
		return false
	}
	d := normalizeDomain(host)
	if d == "" {
		return false
	}
	if d == "localhost" || strings.HasSuffix(d, ".local") || strings.HasSuffix(d, ".internal") {
		return true
	}
	if d == "cn" || strings.HasSuffix(d, ".cn") {
		return true
	}
	return domainInSet(d, defaultChinaDomainSet)
}
