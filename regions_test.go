package main

import (
	"encoding/json"
	"reflect"
	"testing"

	"sub-tool/converter"

	"github.com/iancoleman/orderedmap"
)

func TestRegionOverridesAndPlaceholders(t *testing.T) {
	template := orderedmap.New()
	if err := json.Unmarshal([]byte(`{"outbounds":[
		"<dynamic-region-groups>",
		{"tag":"美国","type":"selector","outbounds":["direct","<us-proxies>"]},
		{"tag":"HK","type":"selector"},
		{"tag":"SG","outbounds":["<sg-proxies>"]},
		{"tag":"mix","outbounds":["<all-region-groups>","<美国-proxies>","<jp-proxies>","<all-proxies>"]}
	]}`), template); err != nil {
		t.Fatal(err)
	}
	config := TemplateLogicControlConfiguration{RegionalGroupConfigs: [][]string{
		{"美国", "us", "US"}, {"JP", "jp"}, {"HK", "hk"}, {"SG", "sg"},
	}}
	nodes := []converter.StandardSingBoxOutboundConfiguration{
		{Tag: "US1"}, {Tag: "JP1"}, {Tag: "US2"}, {Tag: "HK1"},
	}
	data, err := json.Marshal(injectNodesAndGroupsIntoTemplate(template, config, nodes))
	if err != nil {
		t.Fatal(err)
	}
	var got struct{ Outbounds []map[string]any }
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	var want []map[string]any
	if err := json.Unmarshal([]byte(`[
		{"tag":"JP","type":"urltest","outbounds":["JP1"],"url":"https://www.gstatic.com/generate_204","interval":"3m","tolerance":150},
		{"tag":"美国","type":"selector","outbounds":["direct","US1","US2"]},
		{"tag":"HK","type":"selector"},
		{"tag":"SG","outbounds":[]},
		{"tag":"mix","outbounds":["美国","JP","HK","US1","US2","JP1","US1","JP1","US2","HK1"]}
	]`), &want); err != nil {
		t.Fatal(err)
	}
	if len(got.Outbounds) != len(want)+len(nodes) || !reflect.DeepEqual(got.Outbounds[:len(want)], want) {
		t.Fatalf("unexpected outbounds: %s", data)
	}
}

func TestOtherRegionsAndHiddenGroups(t *testing.T) {
	for _, tc := range []struct {
		name string
		tags []string
		want string
	}{
		{"overlap", []string{"FR", "US-JP", "DE"}, `[
			{"tag":"main","outbounds":["direct","US","JP","FR","DE"]},
			{"tag":"US","outbounds":["US-JP"]},
			{"tag":"JP","outbounds":["US-JP"]}
		]`},
		{"no remainder", []string{"JP"}, `[
			{"tag":"main","outbounds":["direct","JP"]},
			{"tag":"JP","outbounds":["JP"]}
		]`},
		{"all other", []string{"DE"}, `[
			{"tag":"main","outbounds":["direct","DE"]}
		]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template := orderedmap.New()
			if err := json.Unmarshal([]byte(`{"outbounds":[
				{"tag":"main","default":"parent","_hide_if_empty":false,"outbounds":["direct","parent","HK","<all-region-groups>","<other-proxies>"]},
				{"tag":"parent","_hide_if_empty":true,"outbounds":["child"]},
				{"tag":"child","_hide_if_empty":true,"outbounds":["<hk-proxies>"]},
				"<dynamic-region-groups>",
				{"tag":"US","_hide_if_empty":true,"outbounds":["<us-proxies>"]},
				{"tag":"JP","_hide_if_empty":true,"outbounds":["<jp-proxies>"]}
			]}`), template); err != nil {
				t.Fatal(err)
			}
			config := TemplateLogicControlConfiguration{RegionalGroupConfigs: [][]string{
				{"US", "us"}, {"JP", "jp"}, {"HK", "hk"},
			}}
			var nodes []converter.StandardSingBoxOutboundConfiguration
			for _, tag := range tc.tags {
				nodes = append(nodes, converter.StandardSingBoxOutboundConfiguration{Tag: tag})
			}
			data, err := json.Marshal(injectNodesAndGroupsIntoTemplate(template, config, nodes))
			if err != nil {
				t.Fatal(err)
			}
			var got struct{ Outbounds []map[string]any }
			var want []map[string]any
			if err := json.Unmarshal(data, &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			if len(got.Outbounds) != len(want)+len(nodes) || !reflect.DeepEqual(got.Outbounds[:len(want)], want) {
				t.Fatalf("unexpected outbounds: %s", data)
			}
		})
	}
}

func TestOtherProxiesWithoutRegions(t *testing.T) {
	template := orderedmap.New()
	if err := json.Unmarshal([]byte(`{"outbounds":[{"tag":"main","outbounds":["<other-proxies>"]},"<dynamic-region-groups>"]}`), template); err != nil {
		t.Fatal(err)
	}
	nodes := []converter.StandardSingBoxOutboundConfiguration{{Tag: "DE"}, {Tag: "FR"}}
	injectNodesAndGroupsIntoTemplate(template, TemplateLogicControlConfiguration{}, nodes)
	raw, _ := template.Get("outbounds")
	items := raw.([]interface{})
	group := items[0].(orderedmap.OrderedMap)
	members, _ := group.Get("outbounds")
	if len(items) != 3 || !reflect.DeepEqual(members, []interface{}{"DE", "FR"}) {
		t.Fatalf("unexpected outbounds: %v", items)
	}
}
