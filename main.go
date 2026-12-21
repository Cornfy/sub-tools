package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"sub-tool/converter"

	"github.com/iancoleman/orderedmap"
)

var version = "development"

// SubscriptionUrlListContainer 存储从命令行输入的多个订阅源地址
type SubscriptionUrlListContainer []string

func (container *SubscriptionUrlListContainer) String() string {
	return strings.Join(*container, ", ")
}
func (container *SubscriptionUrlListContainer) Set(inputValue string) error {
	*container = append(*container, inputValue)
	return nil
}

// SingleTemplatePathArgument 确保转换模板路径参数在命令行中仅被指定一次
type SingleTemplatePathArgument struct {
	absoluteOrRelativePath string
	hasBeenExplicitlySet   bool
}

func (argument *SingleTemplatePathArgument) String() string { return argument.absoluteOrRelativePath }
func (argument *SingleTemplatePathArgument) Set(inputValue string) error {
	if argument.hasBeenExplicitlySet {
		return fmt.Errorf("错误: 只能指定一个模板文件")
	}
	argument.absoluteOrRelativePath = inputValue
	argument.hasBeenExplicitlySet = true
	return nil
}

// TemplateLogicControlConfiguration 定义了模板中 `_extra` 字段的结构，用于控制转换逻辑
type TemplateLogicControlConfiguration struct {
	RemoteSubscriptionUrls [][]string `json:"sub_urls"`
	NodeFilterRegexPattern string     `json:"filter_keywords"`
	RegionalGroupConfigs   [][]string `json:"regions"`
}

// ScheduledSubscriptionFetchTask 描述一个待执行的远程订阅抓取任务
type ScheduledSubscriptionFetchTask struct {
	SubscriptionLabel string
	SubscriptionUrl   string
}

func main() {
	var manuallySpecifiedSubscriptionUrls SubscriptionUrlListContainer
	flag.Var(&manuallySpecifiedSubscriptionUrls, "url", "远程订阅源地址 (可多次指定以合并)")

	var providedTemplateFilePath SingleTemplatePathArgument
	flag.Var(&providedTemplateFilePath, "template", "用于生成完整配置的 JSON 模板文件路径")

	destinationPathForRawNodeListJson := flag.String("node-gen", "SKIP", "输出纯节点列表 JSON 的文件路径")
	destinationPathForFullConfigurationJson := flag.String("config-gen", "SKIP", "输出完整 Sing-box 配置文件路径")
	displayVersionInformation := flag.Bool("version", false, "显示当前程序版本号")
	flag.BoolVar(displayVersionInformation, "v", false, "显示当前程序版本号 (简写)")

	flag.Usage = func() {
		bold, cyan, yellow, reset := "\033[1m", "\033[36m", "\033[33m", "\033[0m"
		fmt.Fprintf(os.Stderr, "%s%s🚀 SUB-TOOL - Sing-box 订阅转换工具 (%s)%s\n\n", bold, cyan, version, reset)
		fmt.Fprintf(os.Stderr, "%s用法:%s\n  %s [参数]\n\n", yellow, reset, os.Args[0])
		fmt.Fprintf(os.Stderr, "%s参数列表:%s\n", yellow, reset)
		flag.VisitAll(func(f *flag.Flag) {
			fmt.Fprintf(os.Stderr, "  %s-%-15s%s %s\n", cyan, f.Name, reset, f.Usage)
		})
	}
	flag.Parse()

	if *displayVersionInformation {
		fmt.Printf("Sub-Tool Version: %s\n", version)
		return
	}

	shouldGenerateNodeListFile := checkIfCommandLineFlagWasExplicitlyProvided("node-gen")
	shouldGenerateFullConfigFile := checkIfCommandLineFlagWasExplicitlyProvided("config-gen")
	isAnyOutputDestinationDefined := shouldGenerateNodeListFile || shouldGenerateFullConfigFile
	isAnyInputSourceProvidedViaCli := len(manuallySpecifiedSubscriptionUrls) > 0 || providedTemplateFilePath.hasBeenExplicitlySet

	// 交互逻辑保护：如果用户既没给输入也没给输出参数，显示帮助
	if !isAnyOutputDestinationDefined && !isAnyInputSourceProvidedViaCli {
		flag.Usage()
		return
	}

	// 自动回退逻辑：如果未指定输出文件，默认将结果打印到标准输出 (Stdout)
	if !isAnyOutputDestinationDefined {
		fmt.Fprintln(os.Stderr, "💡 提示: 未指定具体的输出文件路径，默认开启标准输出 (Stdout) 模式")
		if providedTemplateFilePath.hasBeenExplicitlySet {
			shouldGenerateFullConfigFile = true
			*destinationPathForFullConfigurationJson = "-"
		} else {
			shouldGenerateNodeListFile = true
			*destinationPathForRawNodeListJson = "-"
		}
	}

	var parsedTemplateAsOrderedMap *orderedmap.OrderedMap
	var extractedControlLogicConfig TemplateLogicControlConfiguration
	finalEffectiveTemplatePath := providedTemplateFilePath.absoluteOrRelativePath

	if providedTemplateFilePath.hasBeenExplicitlySet {
		fmt.Fprintf(os.Stderr, "📂 已加载用户指定的模板文件: %s\n", finalEffectiveTemplatePath)
	}

	// 显式模板在节点模式下也提供订阅源和过滤规则。
	if shouldGenerateFullConfigFile || providedTemplateFilePath.hasBeenExplicitlySet {
		if finalEffectiveTemplatePath == "" && !checkIfDefaultTemplateFileExists() {
			fmt.Fprintln(os.Stderr, "❌ 错误: 生成完整配置必须提供模板文件。")
			os.Exit(1)
		}
		if finalEffectiveTemplatePath == "" {
			finalEffectiveTemplatePath = "template.json"
			fmt.Fprintln(os.Stderr, "⚠️  未指定模板文件，自动尝试回退至当前目录下的 template.json")
		}
		parsedTemplateAsOrderedMap = readAndParseJsonTemplateIntoOrderedMap(finalEffectiveTemplatePath)
		extractedControlLogicConfig = extractExtraControlConfigurationFromTemplate(parsedTemplateAsOrderedMap)
	}

	// 过滤规则静默加载：如果仅生成节点列表，尝试从默认模板中提取过滤关键字
	if shouldGenerateNodeListFile && !shouldGenerateFullConfigFile && checkIfDefaultTemplateFileExists() && finalEffectiveTemplatePath == "" {
		fmt.Fprintln(os.Stderr, "ℹ️  检测到 template.json，已自动加载其中的过滤规则")
		extractedControlLogicConfig = extractExtraControlConfigurationFromTemplate(readAndParseJsonTemplateIntoOrderedMap("template.json"))
	}

	// --- 订阅源任务归一化 ---
	var subscriptionFetchQueue []ScheduledSubscriptionFetchTask
	if len(manuallySpecifiedSubscriptionUrls) > 0 {
		for index, url := range manuallySpecifiedSubscriptionUrls {
			subscriptionFetchQueue = append(subscriptionFetchQueue, ScheduledSubscriptionFetchTask{
				SubscriptionLabel: fmt.Sprintf("CLI-Input-%d", index+1),
				SubscriptionUrl:   url,
			})
		}
	} else {
		for _, urlPair := range extractedControlLogicConfig.RemoteSubscriptionUrls {
			if len(urlPair) >= 2 {
				subscriptionFetchQueue = append(subscriptionFetchQueue, ScheduledSubscriptionFetchTask{
					SubscriptionLabel: urlPair[0],
					SubscriptionUrl:   urlPair[1],
				})
			}
		}
	}

	if len(subscriptionFetchQueue) == 0 {
		fmt.Fprintln(os.Stderr, "❌ 错误: 未找到任何有效的远程订阅源地址。")
		os.Exit(1)
	}

	// 执行抓取与转换逻辑
	standardizedOutboundNodesList := fetchAndConvertProxiesFromRemoteSources(subscriptionFetchQueue, extractedControlLogicConfig)

	if len(standardizedOutboundNodesList) == 0 {
		fmt.Fprintln(os.Stderr, "❌ 错误: 在提供的所有订阅源中均未找到有效节点，操作已终止。")
		os.Exit(1)
	}

	// 输出动作 1: 生成纯节点 JSON 列表
	if shouldGenerateNodeListFile {
		fmt.Fprintln(os.Stderr, "📝 正在构建节点 JSON 列表...")
		nodeListJsonData, _ := json.MarshalIndent(standardizedOutboundNodesList, "", "  ")
		writeOutputContentToDestination(
			string(nodeListJsonData),
			*destinationPathForRawNodeListJson,
			"节点列表",
		)
	}

	// 输出动作 2: 执行模板注入生成完整 Sing-box 配置
	if shouldGenerateFullConfigFile {
		fmt.Fprintln(os.Stderr, "⚙️  正在执行占位符动态注入逻辑...")
		finalConfigResultMap := injectNodesAndGroupsIntoTemplate(
			parsedTemplateAsOrderedMap,
			extractedControlLogicConfig,
			standardizedOutboundNodesList,
		)

		var outputBuffer bytes.Buffer
		jsonEncoder := json.NewEncoder(&outputBuffer)
		jsonEncoder.SetEscapeHTML(false)
		jsonEncoder.SetIndent("", "  ")
		jsonEncoder.Encode(finalConfigResultMap)

		writeOutputContentToDestination(
			outputBuffer.String(),
			*destinationPathForFullConfigurationJson,
			"完整配置文件",
		)
	}
}

func fetchAndConvertProxiesFromRemoteSources(
	fetchTasks []ScheduledSubscriptionFetchTask,
	controlConfig TemplateLogicControlConfiguration,
) []converter.StandardSingBoxOutboundConfiguration {

	finalNodesCollection := []converter.StandardSingBoxOutboundConfiguration{}
	nodeUniqueFingerprintRegistry := make(map[string]bool)

	var aggregateFoundCount, aggregateFilteredCount, aggregateDuplicateCountInt int

	var filterRegexCompiler *regexp.Regexp
	if controlConfig.NodeFilterRegexPattern != "" {
		filterRegexCompiler = regexp.MustCompile("(?i)" + controlConfig.NodeFilterRegexPattern)
	}

	for taskIndex, task := range fetchTasks {
		fmt.Fprintf(os.Stderr, "🌐 [%d/%d] 正在请求远程订阅: [%s]\n", taskIndex+1, len(fetchTasks), task.SubscriptionLabel)

		rawEncryptedContent, downloadError := downloadRawContentFromRemoteUrl(task.SubscriptionUrl)
		if downloadError != nil {
			fmt.Fprintf(os.Stderr, "   ⚠️  读取失败: %s\n", downloadError)
			continue
		}

		// 尝试进行鲁棒性 Base64 解码
		decodedContent, decodingError := converter.AttemptRobustBase64DecodingOfSubscriptionContent(rawEncryptedContent)
		if decodingError != nil {
			decodedContent = rawEncryptedContent // 如果解码失败，尝试作为明文解析
		}

		var sourceParsed, sourceFiltered, sourceDuplicates, sourceAdded, sourceInvalid int
		failureCounts := make(map[string]int)
		contentLines := strings.Split(decodedContent, "\n")

		for _, singleLine := range contentLines {
			sanitizedLine := strings.TrimSpace(singleLine)
			if sanitizedLine == "" {
				continue
			}

			nodeObject, conversionError := converter.ConvertRawSubscriptionProtocolUriIntoStandardSingBoxOutbound(sanitizedLine)
			if conversionError != nil || nodeObject == nil {
				sourceInvalid++
				failureCounts[converter.DetermineSubscriptionRecordFailureCategoryFromConversionError(sanitizedLine, conversionError)]++
				continue
			}

			sourceParsed++

			// 匹配过滤逻辑
			if filterRegexCompiler != nil && filterRegexCompiler.MatchString(nodeObject.Tag) {
				sourceFiltered++
				continue
			}

			// 去重逻辑：基于 服务器+端口+名称 生成指纹
			uniqueFingerprint := fmt.Sprintf("%s:%d:%s", nodeObject.ServerAddress, nodeObject.ServerPort, nodeObject.Tag)
			if nodeUniqueFingerprintRegistry[uniqueFingerprint] {
				sourceDuplicates++
				continue
			}

			finalNodesCollection = append(finalNodesCollection, *nodeObject)
			nodeUniqueFingerprintRegistry[uniqueFingerprint] = true
			sourceAdded++
		}

		aggregateFoundCount += sourceParsed
		aggregateFilteredCount += sourceFiltered
		aggregateDuplicateCountInt += sourceDuplicates

		fmt.Fprintf(os.Stderr, "   ✅ 处理统计: 解析 %d | 过滤 %d | 重复 %d | 新增 %d | 无效/不支持 %d\n",
			sourceParsed, sourceFiltered, sourceDuplicates, sourceAdded, sourceInvalid)
		var categories []string
		for category := range failureCounts {
			categories = append(categories, category)
		}
		sort.Strings(categories)
		for _, category := range categories {
			fmt.Fprintf(os.Stderr, "   🔎 跳过原因: %s | %d 条\n", category, failureCounts[category])
		}
	}

	fmt.Fprintf(os.Stderr, "📊 最终汇总: 总发现 %d | 已过滤 %d | 已去重 %d | 最终保留 %d 个节点\n",
		aggregateFoundCount, aggregateFilteredCount, aggregateDuplicateCountInt, len(finalNodesCollection))

	return finalNodesCollection
}

func injectNodesAndGroupsIntoTemplate(
	templateMap *orderedmap.OrderedMap,
	controlConfig TemplateLogicControlConfiguration,
	availableNodes []converter.StandardSingBoxOutboundConfiguration,
) *orderedmap.OrderedMap {
	templateMap.Delete("_extra")
	raw, _ := templateMap.Get("outbounds")
	outbounds, ok := raw.([]interface{})
	if !ok {
		return templateMap
	}

	allTags := make([]string, 0, len(availableNodes))
	for _, node := range availableNodes {
		allTags = append(allTags, node.Tag)
	}

	// regions: [组名, 正则, 可选占位符短名]。组名本身也可用于占位符。
	regionTags := make(map[string][]string)
	placeholders := make(map[string][]string)
	var labels []string
	matched := make(map[string]bool)
	for _, rule := range controlConfig.RegionalGroupConfigs {
		if len(rule) < 2 || rule[0] == "" {
			continue
		}
		label := rule[0]
		if _, exists := regionTags[label]; exists {
			continue
		}
		pattern, err := regexp.Compile("(?i)" + rule[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "⚠️ 地区 %q 正则无效: %v\n", label, err)
			continue
		}
		var matches []string
		for _, tag := range allTags {
			if pattern.MatchString(tag) {
				matches = append(matches, tag)
				matched[tag] = true
			}
		}
		labels = append(labels, label)
		regionTags[label] = matches
		placeholders["<"+strings.ToLower(label)+"-proxies>"] = matches
		if len(rule) > 2 && rule[2] != "" {
			placeholders["<"+strings.ToLower(rule[2])+"-proxies>"] = matches
		}
	}

	// 按订阅顺序取所有地区的补集，仅提供节点，不生成地区组。
	var otherTags []string
	for _, tag := range allTags {
		if !matched[tag] {
			otherTags = append(otherTags, tag)
		}
	}
	placeholders["<other-proxies>"] = otherTags

	// 先收集手动组，使覆盖行为与动态占位符的位置无关。
	manual := make(map[string]bool)
	for _, item := range outbounds {
		if group, ok := item.(orderedmap.OrderedMap); ok {
			tag, _ := group.Get("tag")
			if label, ok := tag.(string); ok {
				manual[label] = true
			}
		}
	}

	hidden := make(map[string]bool)
	var dynamic []interface{}
	var groupTags []string
	for _, label := range labels {
		tags := regionTags[label]
		if len(tags) == 0 {
			if !manual[label] {
				hidden[label] = true
			}
			continue
		}
		groupTags = append(groupTags, label)
		if !manual[label] {
			dynamic = append(dynamic, converter.StandardSingBoxOutboundConfiguration{
				Type:                "urltest",
				Tag:                 label,
				Outbounds:           tags,
				ConnectivityTestUrl: "https://www.gstatic.com/generate_204",
				TestInterval:        "3m",
				ToleranceValue:      150,
			})
		}
	}
	placeholders["<all-proxies>"] = allTags
	placeholders["<all-region-groups>"] = groupTags

	var result []interface{}
	for _, item := range outbounds {
		if item == "<dynamic-region-groups>" {
			result = append(result, dynamic...)
			continue
		}
		group, ok := item.(orderedmap.OrderedMap)
		if !ok {
			result = append(result, item)
			continue
		}
		// 手动出站只展开显式占位符，不补字段。
		rawMembers, _ := group.Get("outbounds")
		if members, ok := rawMembers.([]interface{}); ok {
			expanded := make([]interface{}, 0, len(members))
			for _, member := range members {
				name, isString := member.(string)
				if tags, found := placeholders[strings.ToLower(name)]; isString && found {
					for _, tag := range tags {
						expanded = append(expanded, tag)
					}
				} else {
					expanded = append(expanded, member)
				}
			}
			group.Set("outbounds", expanded)
		}
		result = append(result, group)
	}
	result = pruneEmptyGroups(result, hidden)
	for _, node := range availableNodes {
		result = append(result, node)
	}
	templateMap.Set("outbounds", result)
	return templateMap
}

// 删除空组后，引用它的上层组也可能变空，逐轮处理直到没有新增隐藏组。
func pruneEmptyGroups(items []interface{}, hidden map[string]bool) []interface{} {
	for {
		before := len(hidden)
		kept := items[:0]
		for _, item := range items {
			group, ok := item.(orderedmap.OrderedMap)
			if !ok {
				kept = append(kept, item)
				continue
			}
			raw, _ := group.Get("outbounds")
			members, hasList := raw.([]interface{})
			if hasList {
				filtered := members[:0]
				for _, member := range members {
					if tag, ok := member.(string); ok && hidden[tag] {
						continue
					}
					filtered = append(filtered, member)
				}
				group.Set("outbounds", filtered)
				members = filtered
			}
			value, _ := group.Get("default")
			if tag, ok := value.(string); ok && hidden[tag] {
				group.Delete("default")
			}
			hide, _ := group.Get("_hide_if_empty")
			if hide == true && len(members) == 0 {
				value, _ := group.Get("tag")
				if tag, ok := value.(string); ok {
					hidden[tag] = true
				}
				continue
			}
			kept = append(kept, group)
		}
		items = kept
		if len(hidden) == before {
			break
		}
	}
	for i, item := range items {
		if group, ok := item.(orderedmap.OrderedMap); ok {
			group.Delete("_hide_if_empty")
			items[i] = group
		}
	}
	return items
}

func writeOutputContentToDestination(finalContentBody, destinationPath, contentLabel string) {
	if destinationPath == "SKIP" {
		return
	}
	if destinationPath == "" || destinationPath == "-" {
		fmt.Println(finalContentBody)
		return
	}

	writeError := os.WriteFile(destinationPath, []byte(finalContentBody), 0644)
	if writeError != nil {
		fmt.Fprintf(os.Stderr, "❌ 错误: 写入%s到文件失败: %v\n", contentLabel, writeError)
	} else {
		fmt.Fprintf(os.Stderr, "✅ %s已成功保存至: %s\n", contentLabel, destinationPath)
	}
}

func readAndParseJsonTemplateIntoOrderedMap(filePath string) *orderedmap.OrderedMap {
	fileBytes, readError := os.ReadFile(filePath)
	if readError != nil {
		fmt.Fprintf(os.Stderr, "❌ 错误: 无法读取指定的模板文件 %s\n", filePath)
		os.Exit(1)
	}
	targetMap := orderedmap.New()
	json.Unmarshal(fileBytes, &targetMap)
	return targetMap
}

func extractExtraControlConfigurationFromTemplate(orderedTemplate *orderedmap.OrderedMap) TemplateLogicControlConfiguration {
	var controlConfig TemplateLogicControlConfiguration
	if extraNode, exists := orderedTemplate.Get("_extra"); exists {
		jsonBytes, _ := json.Marshal(extraNode)
		json.Unmarshal(jsonBytes, &controlConfig)
	}
	return controlConfig
}

const maximumSubscriptionResponseBodySizeInBytes = 16 << 20

var subscriptionDownloadHttpClient = &http.Client{Timeout: 30 * time.Second, Transport: subscriptionTransport()}

// 下载错误使用固定提示，避免原始 HTTP 错误泄露订阅地址中的令牌。
func downloadRawContentFromRemoteUrl(targetUrl string) (string, error) {
	httpClientResponse, requestError := subscriptionDownloadHttpClient.Get(targetUrl)
	if requestError != nil {
		return "", subscriptionRequestError(requestError)
	}
	defer httpClientResponse.Body.Close()
	if httpClientResponse.StatusCode < 200 || httpClientResponse.StatusCode >= 300 {
		return "", fmt.Errorf("订阅服务器返回 HTTP %d", httpClientResponse.StatusCode)
	}
	responseBodyBytes, readError := io.ReadAll(io.LimitReader(httpClientResponse.Body, maximumSubscriptionResponseBodySizeInBytes+1))
	if readError != nil {
		return "", errors.New("订阅正文读取失败")
	}
	if len(responseBodyBytes) > maximumSubscriptionResponseBodySizeInBytes {
		return "", errors.New("订阅正文超过 16 MiB 限制")
	}
	content := strings.TrimSpace(strings.TrimPrefix(string(responseBodyBytes), "\ufeff"))
	if content == "" {
		return "", errors.New("订阅正文为空")
	}
	return content, nil
}

func checkIfCommandLineFlagWasExplicitlyProvided(flagName string) bool {
	wasProvided := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == flagName {
			wasProvided = true
		}
	})
	return wasProvided
}

func checkIfDefaultTemplateFileExists() bool {
	fileInfo, checkError := os.Stat("template.json")
	return checkError == nil && !fileInfo.IsDir()
}
