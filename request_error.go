package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// 原始错误可能包含订阅 URL、域名或令牌，只输出已知的诊断字段。
func subscriptionRequestError(err error) error {
	stage := "网络请求"
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var op *net.OpError
	switch {
	case errors.As(err, &dns):
		stage = "DNS 解析"
		if dns.Server == "dnsproxyd" {
			stage += "，Android dnsproxyd"
		}
		if addr, e := netip.ParseAddrPort(dns.Server); e == nil {
			stage += "，服务器 " + addr.String()
		}
	case errors.As(err, &cert):
		stage = "TLS 证书校验"
	case errors.As(err, &op):
		stage = "网络连接"
	}
	var errno syscall.Errno
	var network net.Error
	reason := "未知错误"
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &network) && network.Timeout()):
		reason = "超时"
	case errors.Is(err, context.Canceled):
		reason = "请求已取消"
	case errors.As(err, &errno):
		reason = errno.Error()
	case dns != nil:
		switch {
		case dns.IsNotFound:
			reason = "域名不存在或没有可用地址"
		case dns.IsTemporary:
			reason = "临时解析错误"
		default:
			reason = "解析器未返回可用地址"
		}
	case cert != nil:
		reason = "证书验证失败"
	}
	return fmt.Errorf("订阅请求失败（%s：%s）", stage, reason)
}
