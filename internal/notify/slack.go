package notify

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/slack-go/slack"
)

// SlackWebhookNotifier delivers alerts to a Slack Incoming Webhook URL using
// github.com/slack-go/slack.
type SlackWebhookNotifier struct {
	webhookURL string
	client     *http.Client
}

// NewSlackWebhook constructs a Slack Incoming Webhook notifier.
func NewSlackWebhook(webhookURL string, hc *http.Client) (*SlackWebhookNotifier, error) {
	u := strings.TrimSpace(webhookURL)
	if u == "" {
		return nil, errors.New("slack webhook URL is required")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &SlackWebhookNotifier{webhookURL: u, client: hc}, nil
}

// Name returns "slack-webhook".
func (*SlackWebhookNotifier) Name() string { return "slack-webhook" }

// Send posts ev to the configured Slack Incoming Webhook with Block Kit formatting.
func (s *SlackWebhookNotifier) Send(ctx context.Context, ev *Event) error {
	blocks := buildSlackBlocks(ev)
	msg := &slack.WebhookMessage{
		Text:   fallbackText(ev),
		Blocks: &slack.Blocks{BlockSet: blocks},
	}
	if err := slack.PostWebhookCustomHTTPContext(ctx, s.webhookURL, s.client, msg); err != nil {
		return fmt.Errorf("post slack webhook: %w", err)
	}
	return nil
}

// SlackBotNotifier delivers alerts to a Slack channel using a Bot OAuth token
// via github.com/slack-go/slack.
type SlackBotNotifier struct {
	api     *slack.Client
	channel string
}

// NewSlackBot constructs a Slack Bot API notifier posting to channel.
func NewSlackBot(token, channel string, opts ...slack.Option) (*SlackBotNotifier, error) {
	tok := strings.TrimSpace(token)
	ch := strings.TrimSpace(channel)
	if tok == "" {
		return nil, errors.New("slack bot token is required")
	}
	if ch == "" {
		return nil, errors.New("slack channel is required")
	}
	allOpts := append([]slack.Option{slack.OptionHTTPClient(&http.Client{Timeout: 15 * time.Second})}, opts...)
	return &SlackBotNotifier{
		api:     slack.New(tok, allOpts...),
		channel: ch,
	}, nil
}

// Name returns "slack-bot".
func (*SlackBotNotifier) Name() string { return "slack-bot" }

// Send posts ev to the configured Slack channel using Block Kit formatting.
func (s *SlackBotNotifier) Send(ctx context.Context, ev *Event) error {
	blocks := buildSlackBlocks(ev)
	_, _, err := s.api.PostMessageContext(
		ctx,
		s.channel,
		slack.MsgOptionText(fallbackText(ev), false),
		slack.MsgOptionBlocks(blocks...),
	)
	if err != nil {
		return fmt.Errorf("post slack message: %w", err)
	}
	return nil
}

func fallbackText(ev *Event) string {
	if ev.Summary != "" {
		return fmt.Sprintf("%s — %s", ev.Title, ev.Summary)
	}
	return ev.Title
}

func buildSlackBlocks(ev *Event) []slack.Block {
	var blocks []slack.Block
	if ev.Title != "" {
		blocks = append(blocks, slack.NewHeaderBlock(
			slack.NewTextBlockObject(slack.PlainTextType, ev.Title, false, false),
		))
	}
	if ev.Summary != "" {
		blocks = append(blocks, slack.NewSectionBlock(
			slack.NewTextBlockObject(slack.MarkdownType, ev.Summary, false, false),
			nil, nil,
		))
	}
	if len(ev.Expiring) > 0 {
		var lines []string
		limit := min(len(ev.Expiring), 20)
		for _, item := range ev.Expiring[:limit] {
			lines = append(lines, fmt.Sprintf("• *%s* %#q (%s) — expires %#q", item.Kind, item.ID, item.Subject, item.ExpiresAt))
		}
		if len(ev.Expiring) > limit {
			lines = append(lines, fmt.Sprintf("… and %d more", len(ev.Expiring)-limit))
		}
		blocks = append(blocks, slack.NewSectionBlock(
			slack.NewTextBlockObject(slack.MarkdownType, strings.Join(lines, "\n"), false, false),
			nil, nil,
		))
	}
	if !ev.SentAt.IsZero() {
		blocks = append(blocks, slack.NewContextBlock(
			"",
			slack.NewTextBlockObject(slack.MarkdownType, fmt.Sprintf("Source: *%s* | %s", ev.Source, ev.SentAt.UTC().Format(time.RFC3339)), false, false),
		))
	}
	return blocks
}
