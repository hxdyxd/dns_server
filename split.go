package main

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/miekg/dns"
)

// 应答地址分类。只看 Answer 段里的 A/AAAA，不看 Additional。
type ipClass int

const (
	classFail ipClass = iota
	classNoAddr
	classCN
	classNonCN
	classMixed
)

type groupResult struct {
	resp  *dns.Msg
	label string
	err   error
}

func (r *Resolver) resolveSplit(ctx context.Context, cfg *Config, req *dns.Msg) (*dns.Msg, string, error) {
	q := req.Copy()
	q.RecursionDesired = true
	if q.IsEdns0() == nil {
		q.SetEdns0(1232, false)
	}
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addrQuery := false
	if len(q.Question) > 0 {
		switch q.Question[0].Qtype {
		case dns.TypeA, dns.TypeAAAA:
			addrQuery = true
		}
	}

	cnCh := make(chan groupResult, 1)
	ovCh := make(chan groupResult, 1)
	go func() {
		resp, label, err := r.forwardList(qctx, cfg.Split.CN, q.Copy(), timeout, true)
		cnCh <- groupResult{resp, label, err}
	}()
	go func() {
		resp, label, err := r.forwardList(qctx, cfg.Split.Overseas, q.Copy(), timeout, true)
		ovCh <- groupResult{resp, label, err}
	}()

	var cn, ov *groupResult
	for cn == nil || ov == nil {
		select {
		case res := <-cnCh:
			cn = &res
			// 国内已经给出境内地址时不必再等境外，这是最常见的路径。
			c := classifyAnswer(cn.resp, cn.err)
			if addrQuery && (c == classCN || c == classMixed) {
				return cn.resp, "split:cn:" + cn.label, nil
			}
			if !addrQuery && cn.err == nil && cn.resp != nil && cn.resp.Rcode == dns.RcodeSuccess && len(cn.resp.Answer) > 0 {
				return cn.resp, "split:cn:" + cn.label, nil
			}
		case res := <-ovCh:
			ov = &res
		case <-qctx.Done():
			select {
			case res := <-cnCh:
				if cn == nil {
					cn = &res
				}
			default:
			}
			select {
			case res := <-ovCh:
				if ov == nil {
					ov = &res
				}
			default:
			}
			if cn == nil {
				cn = &groupResult{err: qctx.Err()}
			}
			if ov == nil {
				ov = &groupResult{err: qctx.Err()}
			}
		}
	}
	resp, src, err := pickSplit(cn, ov, addrQuery)
	if err != nil {
		return nil, "", err
	}
	return resp, src, nil
}

// forwardList 按顺序尝试一组上游。
// skipBadRcode 为 true 时，SERVFAIL / REFUSED 等非权威结果会继续尝试下一个上游。
func (r *Resolver) forwardList(ctx context.Context, ups []Upstream, q *dns.Msg, timeout time.Duration, skipBadRcode bool) (*dns.Msg, string, error) {
	var lastErr error = fmt.Errorf("无可用上游")
	for _, up := range ups {
		resp, err := r.exchangeUpstream(ctx, up, q, timeout)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			continue
		}
		if resp == nil || !resp.Response {
			lastErr = fmt.Errorf("上游 %s://%s 返回无效应答", up.Protocol, up.Address)
			continue
		}
		if skipBadRcode && !responseUsable(resp) {
			lastErr = fmt.Errorf("上游 %s://%s 返回 %s", up.Protocol, up.Address, dns.RcodeToString[resp.Rcode])
			continue
		}
		return resp, fmt.Sprintf("%s://%s", up.Protocol, up.Address), nil
	}
	return nil, "", lastErr
}

func responseUsable(resp *dns.Msg) bool {
	if resp == nil || !resp.Response {
		return false
	}
	switch resp.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
		return true
	default:
		return false
	}
}

func classifyAnswer(resp *dns.Msg, err error) ipClass {
	if err != nil || !responseUsable(resp) {
		return classFail
	}
	var hasCN, hasNon bool
	for _, rr := range resp.Answer {
		var ip net.IP
		switch v := rr.(type) {
		case *dns.A:
			ip = v.A
		case *dns.AAAA:
			ip = v.AAAA
		default:
			continue
		}
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		if ipInChina(ip) {
			hasCN = true
		} else {
			hasNon = true
		}
	}
	switch {
	case hasCN && hasNon:
		return classMixed
	case hasCN:
		return classCN
	case hasNon:
		return classNonCN
	default:
		return classNoAddr
	}
}

// pickSplit 在两组都返回后选择结果。
//
// 地址查询（A/AAAA）：
//   - 国内返回了境内地址 → 用国内
//   - 否则境外返回了境外地址 → 用境外
//   - 境外只返回境内地址 → 丢弃，回退到国内可用结果
//   - 两边都没有可用结果才失败；只剩境外的境内地址时作为最后兜底
//
// 其他类型没有地址可判断，国内有结果就用国内。
func pickSplit(cn, ov *groupResult, addrQuery bool) (*dns.Msg, string, error) {
	if cn == nil {
		cn = &groupResult{err: fmt.Errorf("国内上游无结果")}
	}
	if ov == nil {
		ov = &groupResult{err: fmt.Errorf("境外上游无结果")}
	}
	cnC := classifyAnswer(cn.resp, cn.err)
	ovC := classifyAnswer(ov.resp, ov.err)

	if !addrQuery {
		if cnC != classFail {
			return cn.resp, "split:cn:" + cn.label, nil
		}
		if ovC != classFail {
			return ov.resp, "split:overseas:" + ov.label, nil
		}
		return nil, "", fmt.Errorf("分流失败: 国内 %v; 境外 %v", cn.err, ov.err)
	}

	switch {
	case cnC == classCN || cnC == classMixed:
		return cn.resp, "split:cn:" + cn.label, nil
	case ovC == classNonCN || ovC == classMixed:
		return ov.resp, "split:overseas:" + ov.label, nil
	case cnC == classNonCN:
		return cn.resp, "split:cn:" + cn.label, nil
	case cnC == classNoAddr && ovC == classNoAddr:
		if len(cn.resp.Answer) == 0 && len(ov.resp.Answer) > 0 {
			return ov.resp, "split:overseas:" + ov.label, nil
		}
		return cn.resp, "split:cn:" + cn.label, nil
	case cnC == classNoAddr:
		return cn.resp, "split:cn:" + cn.label, nil
	case ovC == classNoAddr:
		return ov.resp, "split:overseas:" + ov.label, nil
	case ovC == classCN:
		// 境外应答全是境内地址，国内又失败：最后兜底，避免直接 SERVFAIL。
		return ov.resp, "split:overseas:" + ov.label + ":cn-ip", nil
	default:
		return nil, "", fmt.Errorf("分流失败: 国内 %v; 境外 %v", cn.err, ov.err)
	}
}
