package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Fixed, local observation only. Never return raw text from the display.
const displaySchema = "mncs-fabric.display.v1"

type displayReceipt struct {
	Boot, Image       string
	Epoch, Build, Pid uint64
}
type progressClock struct {
	boot     string
	pid, seq uint64
	at       time.Time
	moved    bool
}

func (p *progressClock) advance(boot string, pid, seq uint64, now time.Time) bool {
	if p.boot != boot || p.pid != pid || seq < p.seq || now.Sub(p.at) > 24*time.Second {
		*p = progressClock{boot, pid, seq, now, false}
	} else if seq > p.seq {
		p.moved = true
		p.seq = seq
		p.at = now
	}
	return p.moved && now.Sub(p.at) <= 18*time.Second
}

var displayClock progressClock
var sampledAt time.Time
var sampledBoot string
var sample obj

func counter(s string) uint64 { v, _ := strconv.ParseUint(s, 10, 64); return v }
func procFields(path string) []string {
	b, _ := os.ReadFile(path)
	if len(b) > 65536 {
		return nil
	}
	return strings.Fields(string(b))
}
func sampleMachine(m obj) {
	if v := procFields("/proc/uptime"); len(v) > 0 {
		m["uptime_cs"] = counter(strings.Replace(v[0], ".", "", 1))
	}
	if v := procFields("/proc/stat"); len(v) > 8 {
		var sum uint64
		for _, x := range v[1:9] {
			sum += counter(x)
		}
		m["cpu_ticks"] = sum
		m["idle_ticks"] = counter(v[4])
		m["iowait_ticks"] = counter(v[5])
	}
	for k, path := range map[string]string{"rx_bytes": "/sys/class/net/wlan0/statistics/rx_bytes", "tx_bytes": "/sys/class/net/wlan0/statistics/tx_bytes", "temp_mc": "/sys/class/thermal/thermal_zone0/temp"} {
		if v := observationText(path); v != "" {
			m[k] = counter(v)
		}
	}
	if v := procFields("/sys/block/mmcblk0/stat"); len(v) > 6 {
		m["written_sectors"] = counter(v[6])
		m["read_sectors"] = counter(v[2])
	}
	m["available_kib"] = memory() / 1024
}
func procUI(m obj, desktop, screen uint64) bool {
	paths, _ := os.ReadDir("/proc")
	var ticks, rss, peak, start, terminal, renderer, owner uint64
	var count int
	var anon, file, shared uint64
	for _, entry := range paths {
		pid := counter(entry.Name())
		if pid < 2 {
			continue
		}
		path := "/proc/" + entry.Name() + "/"
		v := procFields(path + "stat")
		if len(v) < 24 || v[2] == "Z" || v[2] == "T" || (pid != desktop && counter(v[3]) != desktop) {
			continue
		}
		switch v[1] {
		case "(mncs-desktop)":
			if pid != desktop {
				continue
			}
			owner = pid
			start = counter(v[21])
		case "(screen)":
			if pid != screen {
				continue
			}
			renderer = pid
			m["screen_start_cs"] = counter(v[21])
		case "(terminal)":
			terminal = pid
		case "(mncs-vm)":
		default:
			continue
		}
		count++
		ticks += counter(v[13]) + counter(v[14])
		resident := counter(v[23]) * uint64(os.Getpagesize()/1024)
		rss += resident
		if pid == screen {
			m["renderer_kib"] = resident
			m["renderer_ticks"] = counter(v[13]) + counter(v[14])
		}
		if pid == desktop {
			m["desktop_kib"] = resident
			m["desktop_ticks"] = counter(v[13]) + counter(v[14])
		}
		a := procFields(path + "status")
		for i, x := range a {
			if i+1 >= len(a) {
				break
			}
			switch x {
			case "VmHWM:":
				peak += counter(a[i+1])
			case "RssAnon:":
				anon += counter(a[i+1])
			case "RssFile:":
				file += counter(a[i+1])
			case "RssShmem:":
				shared += counter(a[i+1])
			}
		}
	}
	m["rss_anon_kib"] = anon
	m["rss_file_kib"] = file
	m["rss_shmem_kib"] = shared
	m["ui_ticks"] = ticks
	m["rss_kib"] = rss
	m["sum_hwm_kib"] = peak
	m["desktop_start_cs"] = start
	m["processes"] = count
	return owner > 0 && renderer > 0 && terminal > 0 && rss > 0
}
func displayObservation(boot string) obj {
	now := time.Now()
	if boot == sampledBoot && sample != nil && now.Sub(sampledAt) < 3*time.Second {
		return sample
	}
	m := obj{"schema_version": displaySchema, "healthy": false}
	sampledAt, sampledBoot, sample = now, boot, m
	sampleMachine(m)
	b := observationText("/run/mncs-hdmi-receipt")
	if !strings.HasPrefix(b, "MNCS_DISPLAY_ACCEPTED ") {
		return m
	}
	raw := []byte(strings.TrimPrefix(b, "MNCS_DISPLAY_ACCEPTED "))
	d := json.NewDecoder(bytes.NewReader(raw))
	var r displayReceipt
	if d.Decode(&r) != nil || r.Boot != boot || r.Pid <= 1 || !validID("sha256:"+r.Image) {
		return m
	}
	var frames, pid, t, seq, observed, stamp uint64
	var driver string
	if n, _ := fmt.Sscan(string(raw[d.InputOffset():]), &frames, &pid, &t, &driver); n != 4 || frames < 2 || pid <= 1 || driver != "kmsdrm" {
		return m
	}
	m["image"] = "sha256:" + r.Image
	m["build"] = r.Build
	m["epoch"] = r.Epoch
	m["pid"] = r.Pid
	m["screen"] = pid
	live := procUI(m, r.Pid, pid)
	pulse := observationText("/run/mncs-ui")
	if n, _ := fmt.Sscan(pulse, &seq, &observed, &stamp); n != 3 || observed != pid || seq < frames {
		return m
	}
	if _, err := os.Stat("/etc/mncs-display.json"); err == nil {
		var draws, first, inputs, last, worst, probe, w, h, raster, probeMS uint64
		n, e := fmt.Sscan(pulse, &seq, &observed, &stamp, &draws, &first, &inputs, &last, &worst, &probe, &w, &h, &raster, &probeMS)
		if n != 13 || w < 780 || w > 4096 || h < 390 || h > 2160 || raster > 4294967295 || probeMS > 18000 || e != nil || draws < 2 || draws > seq || first == 0 || probe != 1 || last > worst {
			return m
		}
		fields := strings.Fields(pulse)
		if len(fields) != 13 {
			if len(fields) != 16 {
				return m
			}
			var elapsed, pixels, full uint64
			n, e = fmt.Sscan(strings.Join(fields[13:], " "), &elapsed, &pixels, &full)
			if n != 3 || e != nil || elapsed > 18000 || pixels == 0 || pixels > full {
				return m
			}
			m["last_render_ms"] = elapsed
			m["raster_pixels"] = pixels
			m["full_pixels"] = full
		}
		m["presentations"] = draws
		m["first_ms"] = first
		m["inputs"] = inputs
		m["last_ms"] = last
		m["max_ms"] = worst
		m["navigation"] = true
		m["logical_width"] = w
		m["logical_height"] = h
		m["first_raster_fnv32"] = raster
		m["navigation_ms"] = probeMS
		m["demo_verified"] = true
		graphicsObservation(m, pid, inputs)
	}
	m["frames"] = seq
	moved := displayClock.advance(boot, pid, seq, now)
	m["healthy"] = mncsStep(21, bit(live), bit(moved), 1, m["rss_kib"].(uint64), 196608) == 1
	return m
}
func displayOK(o, p obj) bool {
	want, required := p["display_image"]
	if !required {
		return true
	}
	name, ok := want.(string)
	m, has := o["display"].(obj)
	return ok && validID(name) && has && m["schema_version"] == displaySchema && m["image"] == name && m["healthy"] == true
}
