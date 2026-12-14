using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using AiNetGuard.Gui.Models;
using AiNetGuard.Gui.Services;
using Forms = System.Windows.Forms;

namespace AiNetGuard.Gui
{
    public partial class MainWindow : Window
    {
        public const string DefaultInstallRoot = @"C:\AI-Net-Guard";

        private readonly string _smokeTestOutDir;
        private readonly Dictionary<string, CheckBox> _toggleBoxes = new Dictionary<string, CheckBox>(StringComparer.OrdinalIgnoreCase);
        private enum BusyOperationKind
        {
            None,
            ApplyPolicy,
            SyncNode,
            SyncCandidates,
            ToggleSysProxy,
            Regression,
            LeakCheck,
            Uninstall,
            Rescue
        }

        private DispatcherTimer _autoTelemetryTimer;
        private DispatcherTimer _busyElapsedTimer;
        private Stopwatch _busyStopwatch;
        private BusyOperationKind _busyOpKind = BusyOperationKind.None;
        private bool _busyFinished;
        private string _busyStageLabel = "";
        private string _lastBusyClock = "";
        private int? _busyProgressPercent;
        private StatusTone _busyCompletedTone = StatusTone.Neutral;

        private LiveSystemSnapshot _snapshot;
        private GuardPolicy _appliedPolicy;
        private GuardPolicy _draftPolicy;
        private bool _suppressUiEvents;
        private bool _isBusy;
        private bool _revealFullNodeIp;
        private bool _smokeTestExecuted;

        public MainWindow(string smokeTestOutDir = null)
        {
            _smokeTestOutDir = smokeTestOutDir;
            InitializeComponent();
            LocalizationService.LoadLanguagePreference(DefaultInstallRoot);
            ApplyLanguage();

            Loaded += MainWindow_Loaded;
            ContentRendered += MainWindow_ContentRendered;
        }

        private void LangSwitchBtn_Click(object sender, RoutedEventArgs e)
        {
            LocalizationService.ToggleLanguage(DefaultInstallRoot);
            ApplyLanguage();
        }

        private void ApplyLanguage()
        {
            Title = LocalizationService.T("AppTitle");
            if (HeaderVersionBadgeText != null) HeaderVersionBadgeText.Text = LocalizationService.T("HeaderVersionBadge");
            if (HeaderSubtitleText != null) HeaderSubtitleText.Text = LocalizationService.T("HeaderSubtitle");
            if (RescueBtnText != null) RescueBtnText.Text = LocalizationService.T("RescueBtn");
            if (RescueBtn != null) RescueBtn.ToolTip = LocalizationService.T("RescueBtnToolTip");

            if (OpenDirBtnText != null) OpenDirBtnText.Text = LocalizationService.T("OpenDirBtn");
            if (RefreshBtnText != null) RefreshBtnText.Text = LocalizationService.T("RefreshBtn");

            if (LangSwitchBtnText != null) LangSwitchBtnText.Text = LocalizationService.T("LangSwitchBtn");
            if (LangSwitchBtn != null) LangSwitchBtn.ToolTip = LocalizationService.T("LangSwitchBtnToolTip");

            if (CardFirewallTitle != null) CardFirewallTitle.Text = LocalizationService.T("CardFirewallTitle");
            if (CardTunTitle != null) CardTunTitle.Text = LocalizationService.T("CardTunTitle");
            if (CardNodeTitle != null) CardNodeTitle.Text = LocalizationService.T("CardNodeTitle");
            if (SyncNodeNowBtn != null) SyncNodeNowBtn.Content = LocalizationService.T("SyncNow");
            if (CardDnsTitle != null) CardDnsTitle.Text = LocalizationService.T("CardDnsTitle");

            if (V2rayNPathLabel != null) V2rayNPathLabel.Text = LocalizationService.T("V2rayNPathLabel");
            if (BrowseV2rayNBtn != null) BrowseV2rayNBtn.Content = LocalizationService.T("BrowseBtn");
            if (SyncCandidatesBtn != null)
            {
                SyncCandidatesBtn.Content = LocalizationService.T("SyncCandidatesBtn");
                SyncCandidatesBtn.ToolTip = LocalizationService.T("SyncCandidatesTip");
            }

            if (PresetsSectionTitle != null) PresetsSectionTitle.Text = LocalizationService.T("PresetsTitle");
            if (ResetRecommendedBtn != null) ResetRecommendedBtn.Content = LocalizationService.T("ResetRecommendedBtn");
            if (Preset1TitleText != null) Preset1TitleText.Text = LocalizationService.T("Preset1Title");
            if (Preset1BadgeText != null) Preset1BadgeText.Text = LocalizationService.T("Preset1Badge");
            if (Preset2TitleText != null) Preset2TitleText.Text = LocalizationService.T("Preset2Title");
            if (Preset2BadgeText != null) Preset2BadgeText.Text = LocalizationService.T("Preset2Badge");
            if (Preset3TitleText != null) Preset3TitleText.Text = LocalizationService.T("Preset3Title");
            if (Preset3BadgeText != null) Preset3BadgeText.Text = LocalizationService.T("Preset3Badge");

            if (FoundationBannerTitleRun != null) FoundationBannerTitleRun.Text = LocalizationService.T("FoundationTitle");
            if (FoundationBannerTextRun != null) FoundationBannerTextRun.Text = LocalizationService.T("FoundationText");

            if (CopyLogBtn != null) CopyLogBtn.Content = LocalizationService.T("CopyLogBtn");
            if (ClearLogBtn != null) ClearLogBtn.Content = LocalizationService.T("ClearLogBtn");
            if (ToggleConsoleBtn != null)
            {
                ToggleConsoleBtn.Content = ConsoleBodyBorder.Visibility == Visibility.Visible
                    ? LocalizationService.T("ToggleConsoleCollapse")
                    : LocalizationService.T("ToggleConsoleExpand");
            }

            if (UninstallBtnText != null) UninstallBtnText.Text = LocalizationService.T("UninstallBtn");
            if (UninstallBtn != null) UninstallBtn.ToolTip = LocalizationService.T("UninstallBtnToolTip");

            if (RegressionBtnText != null) RegressionBtnText.Text = LocalizationService.T("RegressionBtn");
            if (RegressionBtn != null) RegressionBtn.ToolTip = LocalizationService.T("RegressionBtnToolTip");

            if (LeakCheckBtnText != null) LeakCheckBtnText.Text = LocalizationService.T("LeakCheckBtn");
            if (LeakCheckBtn != null) LeakCheckBtn.ToolTip = LocalizationService.T("LeakCheckBtnToolTip");
            if (ApplyBtn != null) ApplyBtn.Content = LocalizationService.T("ApplyBtn");
            if (ConfirmModalCancelBtn != null) ConfirmModalCancelBtn.Content = LocalizationService.T("Cancel");
            if (ConfirmModalOkBtn != null) ConfirmModalOkBtn.Content = LocalizationService.T("Confirm");
            if (ConfirmModalSubtitle != null) ConfirmModalSubtitle.Text = LocalizationService.T("ConfirmModalSubtitle");

            BuildFeatureCategoryCards();
            if (_draftPolicy != null)
            {
                SyncUiFromState();
            }
        }

        private void MainWindow_Loaded(object sender, RoutedEventArgs e)
        {
            RefreshDashboard(reloadPolicy: true);

            if (string.IsNullOrEmpty(_smokeTestOutDir))
            {
                _autoTelemetryTimer = new DispatcherTimer
                {
                    Interval = TimeSpan.FromSeconds(3.5)
                };
                _autoTelemetryTimer.Tick += AutoTelemetryTimer_Tick;
                _autoTelemetryTimer.Start();
            }
            else
            {
                // In headless or background runner environments, ContentRendered may not fire.
                // Trigger smoke test on dispatcher idle after layout completes.
                Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(async () =>
                {
                    await Task.Delay(250);
                    if (!_smokeTestExecuted)
                    {
                        _smokeTestExecuted = true;
                        await RunAutomatedSmokeTestAsync(_smokeTestOutDir);
                    }
                }));
            }
        }

        protected override void OnClosed(EventArgs e)
        {
            base.OnClosed(e);
            _autoTelemetryTimer?.Stop();
            _busyElapsedTimer?.Stop();
        }

        private async void MainWindow_ContentRendered(object sender, EventArgs e)
        {
            if (!string.IsNullOrEmpty(_smokeTestOutDir) && !_smokeTestExecuted)
            {
                _smokeTestExecuted = true;
                await RunAutomatedSmokeTestAsync(_smokeTestOutDir);
            }
        }

        private void BuildFeatureCategoryCards()
        {
            CategoriesContainer.Children.Clear();
            _toggleBoxes.Clear();

            var grouped = FeatureCatalog.All.GroupBy(f => f.Category);
            foreach (var group in grouped)
            {
                var headerGrid = new Grid { Margin = new Thickness(4, 16, 4, 7) };
                headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                string geomKey = "IconShieldCheck";
                Color iconColor = Color.FromRgb(5, 150, 105);
                Color iconBg = Color.FromRgb(236, 253, 245);
                if (group.Key.Contains("流量") || group.Key.Contains("Traffic"))
                {
                    geomKey = "IconGlobe";
                    iconColor = Color.FromRgb(37, 99, 235);
                    iconBg = Color.FromRgb(239, 246, 255);
                }
                else if (group.Key.Contains("DNS"))
                {
                    geomKey = "IconLock";
                    iconColor = Color.FromRgb(8, 145, 178);
                    iconBg = Color.FromRgb(236, 254, 255);
                }
                else if (group.Key.Contains("路由") || group.Key.Contains("Routing"))
                {
                    geomKey = "IconZap";
                    iconColor = Color.FromRgb(217, 119, 6);
                    iconBg = Color.FromRgb(254, 243, 199);
                }

                var titleStack = new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    VerticalAlignment = VerticalAlignment.Center
                };

                var iconBadge = new Border
                {
                    Width = 22,
                    Height = 22,
                    CornerRadius = new CornerRadius(5),
                    Background = new SolidColorBrush(iconBg),
                    Margin = new Thickness(0, 0, 8, 0),
                    VerticalAlignment = VerticalAlignment.Center
                };

                var catIcon = new System.Windows.Shapes.Path
                {
                    Data = (Geometry)FindResource(geomKey),
                    Stroke = new SolidColorBrush(iconColor),
                    StrokeThickness = 1.8,
                    StrokeStartLineCap = PenLineCap.Round,
                    StrokeEndLineCap = PenLineCap.Round,
                    StrokeLineJoin = PenLineJoin.Round,
                    Width = 12,
                    Height = 12,
                    Stretch = Stretch.Uniform,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                };
                iconBadge.Child = catIcon;
                titleStack.Children.Add(iconBadge);

                var sectionTitle = new TextBlock
                {
                    Text = group.Key,
                    FontSize = 12.5,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = (Brush)FindResource("TextSecondaryBrush"),
                    VerticalAlignment = VerticalAlignment.Center
                };
                titleStack.Children.Add(sectionTitle);
                Grid.SetColumn(titleStack, 0);
                headerGrid.Children.Add(titleStack);

                var items = group.ToList();
                var countBadge = new Border
                {
                    Background = new SolidColorBrush(Color.FromRgb(241, 245, 249)),
                    BorderBrush = (Brush)FindResource("CardBorderBrush"),
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(10),
                    Padding = new Thickness(8, 2, 8, 2),
                    VerticalAlignment = VerticalAlignment.Center
                };
                var countText = new TextBlock
                {
                    Text = LocalizationService.IsEnglish ? $"{items.Count} items" : $"{items.Count} 项特性",
                    FontSize = 10.5,
                    FontWeight = FontWeights.Medium,
                    Foreground = (Brush)FindResource("TextMutedBrush")
                };
                countBadge.Child = countText;
                Grid.SetColumn(countBadge, 1);
                headerGrid.Children.Add(countBadge);

                CategoriesContainer.Children.Add(headerGrid);

                var cardBorder = new Border
                {
                    Background = (Brush)FindResource("CardBgBrush"),
                    BorderBrush = (Brush)FindResource("CardBorderBrush"),
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(10),
                    Margin = new Thickness(0, 0, 0, 4),
                    ClipToBounds = true
                };

                var cardStack = new StackPanel();

                for (int i = 0; i < items.Count; i++)
                {
                    FeatureToggleItem item = items[i];
                    var rowBorder = new Border
                    {
                        Padding = new Thickness(16, 11, 16, 11),
                        BorderBrush = (Brush)FindResource("DividerBrush"),
                        BorderThickness = new Thickness(0, 0, 0, i < items.Count - 1 ? 1 : 0)
                    };

                    var rowGrid = new Grid();
                    rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                    // Left: Title + Badge + Plain Summary
                    var textStack = new StackPanel { Margin = new Thickness(0, 0, 18, 0) };
                    var titleWrap = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };

                    titleWrap.Children.Add(new TextBlock
                    {
                        Text = item.Title,
                        FontSize = 13,
                        FontWeight = FontWeights.SemiBold,
                        Foreground = (Brush)FindResource("TextPrimaryBrush"),
                        VerticalAlignment = VerticalAlignment.Center,
                        Margin = new Thickness(0, 0, 8, 0)
                    });

                    var badgeBorder = new Border
                    {
                        Background = item.IsRecommended
                            ? (Brush)FindResource("SuccessBgBrush")
                            : new SolidColorBrush(Color.FromRgb(245, 245, 247)),
                        BorderBrush = item.IsRecommended
                            ? (Brush)FindResource("SuccessBorderBrush")
                            : (Brush)FindResource("CardBorderBrush"),
                        BorderThickness = new Thickness(1),
                        CornerRadius = new CornerRadius(4),
                        Padding = new Thickness(6, 1.5, 6, 1.5),
                        VerticalAlignment = VerticalAlignment.Center
                    };
                    badgeBorder.Child = new TextBlock
                    {
                        Text = item.BadgeText,
                        FontSize = 10.5,
                        FontWeight = FontWeights.SemiBold,
                        Foreground = item.IsRecommended
                            ? (Brush)FindResource("SuccessTextBrush")
                            : (Brush)FindResource("TextMutedBrush")
                    };
                    titleWrap.Children.Add(badgeBorder);

                    textStack.Children.Add(titleWrap);
                    textStack.Children.Add(new TextBlock
                    {
                        Text = item.Summary,
                        FontSize = 11.5,
                        Foreground = (Brush)FindResource("TextSecondaryBrush"),
                        TextWrapping = TextWrapping.Wrap,
                        LineHeight = 17,
                        Margin = new Thickness(0, 3, 0, 0)
                    });

                    Grid.SetColumn(textStack, 0);
                    rowGrid.Children.Add(textStack);

                    // Right: Fluent ToggleSwitch
                    var toggle = new CheckBox
                    {
                        Style = (Style)FindResource("FluentToggleSwitch"),
                        VerticalAlignment = VerticalAlignment.Center,
                        Tag = item.Key
                    };
                    toggle.Checked += FeatureToggle_Changed;
                    toggle.Unchecked += FeatureToggle_Changed;

                    Grid.SetColumn(toggle, 1);
                    rowGrid.Children.Add(toggle);

                    rowBorder.Child = rowGrid;
                    cardStack.Children.Add(rowBorder);
                    _toggleBoxes[item.Key] = toggle;
                }

                cardBorder.Child = cardStack;
                CategoriesContainer.Children.Add(cardBorder);
            }
        }

        private void RefreshDashboard(bool reloadPolicy)
        {
            string currentV2Input = V2rayNPathBox?.Text?.Trim() ?? "";
            _snapshot = SystemProbeService.Probe(DefaultInstallRoot, currentV2Input);

            if (reloadPolicy || _draftPolicy == null || _appliedPolicy == null || !_snapshot.IsDeployed)
            {
                GuardPolicy loaded = SystemProbeService.LoadOrInferPolicy(DefaultInstallRoot, _snapshot);
                _appliedPolicy = loaded.Clone();
                _draftPolicy = loaded.Clone();
            }

            SyncUiFromState();
        }

        private async Task RefreshDashboardAsync(bool reloadPolicy)
        {
            string currentV2Input = V2rayNPathBox?.Text?.Trim() ?? "";
            bool needReload = reloadPolicy || _draftPolicy == null || _appliedPolicy == null;
            var probed = await Task.Run(() =>
            {
                LiveSystemSnapshot snap = SystemProbeService.Probe(DefaultInstallRoot, currentV2Input);
                GuardPolicy loaded = (needReload || !snap.IsDeployed)
                    ? SystemProbeService.LoadOrInferPolicy(DefaultInstallRoot, snap)
                    : null;
                return Tuple.Create(snap, loaded);
            });
            _snapshot = probed.Item1;
            if (probed.Item2 != null)
            {
                _appliedPolicy = probed.Item2.Clone();
                _draftPolicy = probed.Item2.Clone();
            }
            SyncUiFromState();
        }

        private void UpdateHeroStatusBadge()
        {
            if (_snapshot == null) return;
            if (string.Equals(_snapshot.BaselineState, "Corrupted", StringComparison.OrdinalIgnoreCase))
            {
                GuardStatusBadge.Background = new SolidColorBrush(Color.FromRgb(254, 242, 242));
                GuardStatusBadge.BorderBrush = new SolidColorBrush(Color.FromRgb(254, 202, 202));
                GuardStatusDot.Fill = (Brush)FindResource("DangerBrush");
                GuardStatusText.Foreground = (Brush)FindResource("DangerBrush");
                GuardStatusText.Text = LocalizationService.T("StatusBaselineCorrupted");
                GuardStatusBadge.ToolTip = _snapshot.BaselineSummary;
                return;
            }
            if (_snapshot.HasInterruptedOperation)
            {
                GuardStatusBadge.Background = (Brush)FindResource("WarnBgBrush");
                GuardStatusBadge.BorderBrush = (Brush)FindResource("WarnBorderBrush");
                GuardStatusDot.Fill = new SolidColorBrush(Color.FromRgb(245, 158, 11));
                GuardStatusText.Foreground = (Brush)FindResource("WarnTextBrush");
                GuardStatusText.Text = LocalizationService.T("StatusInterruptedOp");
                GuardStatusBadge.ToolTip = _snapshot.InterruptedOperationSummary;
                return;
            }
            GuardStatusBadge.ToolTip = null;
            if (_snapshot.IsDeployed)
            {
                if (!_snapshot.CnRuleActive)
                {
                    GuardStatusBadge.Background = (Brush)FindResource("WarnBgBrush");
                    GuardStatusBadge.BorderBrush = (Brush)FindResource("WarnBorderBrush");
                    GuardStatusDot.Fill = new SolidColorBrush(Color.FromRgb(245, 158, 11));
                    GuardStatusText.Foreground = (Brush)FindResource("WarnTextBrush");
                    GuardStatusText.Text = LocalizationService.T("StatusStrictActive");
                }
                else
                {
                    GuardStatusBadge.Background = (Brush)FindResource("SuccessBgBrush");
                    GuardStatusBadge.BorderBrush = (Brush)FindResource("SuccessBorderBrush");
                    GuardStatusDot.Fill = (Brush)FindResource("SuccessBrush");
                    GuardStatusText.Foreground = (Brush)FindResource("SuccessTextBrush");
                    if (_snapshot.PendingTestRollbackTask)
                    {
                        string exp = _snapshot.PendingRollbackExpiresAt.HasValue
                            ? $" ({_snapshot.PendingRollbackExpiresAt.Value:HH:mm})"
                            : "";
                        GuardStatusText.Text = LocalizationService.T("StatusTestingPeriod") + exp;
                    }
                    else
                    {
                        GuardStatusText.Text = LocalizationService.T("StatusRunning");
                    }
                }
            }
            else
            {
                GuardStatusBadge.Background = new SolidColorBrush(Color.FromRgb(245, 245, 247));
                GuardStatusBadge.BorderBrush = new SolidColorBrush(Color.FromRgb(229, 229, 234));
                GuardStatusDot.Fill = new SolidColorBrush(Color.FromRgb(142, 142, 147));
                GuardStatusText.Foreground = (Brush)FindResource("TextSecondaryBrush");
                GuardStatusText.Text = LocalizationService.T("StatusNotDeployed");
            }
            if (_snapshot.PendingAdapterRestoreCount > 0)
            {
                GuardStatusBadge.ToolTip = string.Format(LocalizationService.T("StatusPendingAdaptersTip"), _snapshot.PendingAdapterRestoreCount);
            }
        }

        private void UpdateTelemetryCards()
        {
            if (_snapshot == null) return;

            CardFirewallMain.Text = _snapshot.ProfilesAllBlock
                ? LocalizationService.T("CardFirewallBlock")
                : LocalizationService.T("CardFirewallAllow");
            CardFirewallMain.Foreground = _snapshot.ProfilesAllBlock
                ? (Brush)FindResource("SuccessTextBrush")
                : (Brush)FindResource("TextPrimaryBrush");
            string cnText = _snapshot.CnRuleActive
                ? (_snapshot.CnPrefixCount > 0
                    ? LocalizationService.T("CardFirewallCnPrefixes", _snapshot.CnPrefixCount)
                    : LocalizationService.T("CardFirewallCnActive"))
                : (_snapshot.IsDeployed
                    ? LocalizationService.T("CardFirewallCnOff")
                    : LocalizationService.T("CardFirewallCnNone"));
            string aclNotice = _snapshot.AclLocked
                ? LocalizationService.T("CardDnsAclLocked")
                : (_snapshot.IsDeployed ? LocalizationService.T("CardDnsAclUnlocked") : LocalizationService.T("CardDnsAclNotice"));
            CardFirewallSub.Text = $"{cnText} · {LocalizationService.T("CardFirewallRogue", _snapshot.RogueAllowCount)}";
            CardFirewallSub.ToolTip = aclNotice;

            CardTunMain.Text = _snapshot.TunUp
                ? LocalizationService.T("CardTunOnline", _snapshot.ActiveTunName)
                : LocalizationService.T("CardTunOffline");
            CardTunMain.Foreground = _snapshot.TunUp
                ? (Brush)FindResource("AccentBrush")
                : (Brush)FindResource("TextPrimaryBrush");
            string coreSummary = !string.IsNullOrEmpty(_snapshot.RunningCoreSummary) && _snapshot.RunningCoreSummary != "无" && _snapshot.RunningCoreSummary != "none"
                ? LocalizationService.T("CardTunCoreOnline", _snapshot.RunningCoreSummary)
                : LocalizationService.T("CardTunCoreOffline");
            CardTunSub.Text = $"{coreSummary} · {_snapshot.PhysicalNicName}";

            CardNodeMain.Text = FormatNodeDisplay(_snapshot.NodeSummary);
            CardNodeMain.ToolTip = LocalizationService.T("CardNodeMaskTip");
            CardNodeSub.Text = _snapshot.NodeRuleActive
                ? LocalizationService.T("CardNodeRuleValid")
                : (_snapshot.IsDeployed ? LocalizationService.T("CardNodeRuleMissing") : LocalizationService.T("CardNodeNone"));

            string dnsMode = _snapshot.NrptActive
                ? LocalizationService.T("CardDnsNrpt")
                : LocalizationService.T("CardDnsSummary", _snapshot.PhysicalDnsSummary);
            CardDnsMain.Text = dnsMode;
            string smhnrTxt = _snapshot.SmhnrDisabled
                ? LocalizationService.T("CardDnsSmhnrOff")
                : LocalizationService.T("CardDnsSmhnrOn");
            string ramTxt = _snapshot.ZeroResidentTaskReady
                ? LocalizationService.T("CardDnsZeroResidentReady")
                : LocalizationService.T("CardDnsZeroResidentNone");
            CardDnsSub.Text = $"{smhnrTxt} · {ramTxt}";
        }

        private void UpdateSystemProxyBanner()
        {
            if (_snapshot == null || !string.IsNullOrEmpty(_smokeTestOutDir)) return;
            SystemProxyBanner.Visibility = Visibility.Visible;
            if (_snapshot.SystemProxyEnabled)
            {
                // Proxy is enabled (default recommended auto-system-proxy mode for residential/chained nodes)
                SystemProxyBanner.Background = new SolidColorBrush(Color.FromRgb(240, 253, 244)); // #F0FDF4 soft green tint
                SystemProxyBanner.BorderBrush = new SolidColorBrush(Color.FromRgb(134, 239, 172)); // #86EFAC emerald border
                if (SystemProxyIconPath != null)
                {
                    SystemProxyIconPath.Data = (Geometry)FindResource("IconCheckCircle");
                    SystemProxyIconPath.Stroke = new SolidColorBrush(Color.FromRgb(22, 163, 74));
                }
                SystemProxyText.Foreground = new SolidColorBrush(Color.FromRgb(22, 101, 52));     // #166534 dark forest green
                SystemProxyText.Text = LocalizationService.T("SystemProxyOn", _snapshot.SystemProxyServer);

                ClearSysProxyBtn.Content = LocalizationService.T("ClearSysProxyBtnOff");
                ClearSysProxyBtn.Background = Brushes.White;
                ClearSysProxyBtn.Foreground = new SolidColorBrush(Color.FromRgb(71, 85, 105));     // #475569 slate
                ClearSysProxyBtn.BorderBrush = new SolidColorBrush(Color.FromRgb(203, 213, 225));  // #CBD5E1
            }
            else
            {
                // Proxy is disabled (manual override; auto-system-proxy recommended for residential/chained nodes)
                SystemProxyBanner.Background = new SolidColorBrush(Color.FromRgb(254, 252, 232)); // #FEFCE8 soft amber tint
                SystemProxyBanner.BorderBrush = new SolidColorBrush(Color.FromRgb(253, 224, 71));  // #FDE047 amber border
                if (SystemProxyIconPath != null)
                {
                    SystemProxyIconPath.Data = (Geometry)FindResource("IconAlertTriangle");
                    SystemProxyIconPath.Stroke = new SolidColorBrush(Color.FromRgb(217, 119, 6));
                }
                SystemProxyText.Foreground = new SolidColorBrush(Color.FromRgb(133, 77, 14));     // #854D0E dark amber
                SystemProxyText.Text = LocalizationService.T("SystemProxyOff");

                ClearSysProxyBtn.Content = LocalizationService.T("ClearSysProxyBtnOn");
                ClearSysProxyBtn.Background = Brushes.White;
                ClearSysProxyBtn.Foreground = new SolidColorBrush(Color.FromRgb(37, 99, 235));     // #2563EB accent blue
                ClearSysProxyBtn.BorderBrush = new SolidColorBrush(Color.FromRgb(147, 197, 253)); // #93C5FD
            }
        }

        private async void AutoTelemetryTimer_Tick(object sender, EventArgs e)
        {
            if (_isBusy || !string.IsNullOrEmpty(_smokeTestOutDir)) return;

            string currentV2Input = V2rayNPathBox?.Text?.Trim() ?? "";
            string root = DefaultInstallRoot;

            LiveSystemSnapshot freshSnap = null;
            try
            {
                freshSnap = await Task.Run(() => SystemProbeService.Probe(root, currentV2Input));
            }
            catch
            {
                return;
            }

            if (freshSnap == null || _isBusy) return;

            bool wasDeployed = _snapshot != null && _snapshot.IsDeployed;
            _snapshot = freshSnap;

            UpdateHeroStatusBadge();
            UpdateTelemetryCards();
            UpdateSystemProxyBanner();

            if (wasDeployed != _snapshot.IsDeployed)
            {
                UninstallBtn.IsEnabled = !_isBusy && (_snapshot.IsDeployed || _snapshot.BaselineExists);
                RegressionBtn.IsEnabled = !_isBusy && _snapshot.IsDeployed;
                UpdateFooterHintAndButtons();
            }
        }

        private void SyncUiFromState()
        {
            _suppressUiEvents = true;
            try
            {
                // 1. Hero Status Badge
                UpdateHeroStatusBadge();

                // 2. Telemetry 4 Cards
                UpdateTelemetryCards();

                // 3. v2rayN path & System proxy banner
                V2rayNPathBox.Text = _draftPolicy.V2rayNRoot ?? _snapshot.DetectedV2rayNRoot;
                UpdateV2rayNValidationBadge(V2rayNPathBox.Text);
                UpdateSystemProxyBanner();

                // 4. Sync all 17 CheckBoxes
                foreach (var kv in _toggleBoxes)
                {
                    kv.Value.IsChecked = _draftPolicy.GetFlag(kv.Key);
                }

                UpdatePresetCardsHighlight();
                UpdateFooterHintAndButtons();
            }
            finally
            {
                _suppressUiEvents = false;
            }
        }

        private string FormatNodeDisplay(string rawSummary)
        {
            if (string.IsNullOrEmpty(rawSummary)) return LocalizationService.T("CardNodeNone");
            if (_revealFullNodeIp && string.IsNullOrEmpty(_smokeTestOutDir)) return rawSummary;

            // Mask middle two octets of public IPv4 addresses by default to protect screenshots
            return Regex.Replace(rawSummary, @"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b", m =>
            {
                return $"{m.Groups[1].Value}.{m.Groups[2].Value}.*.*";
            });
        }

        private void CardNodeMain_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
        {
            _revealFullNodeIp = !_revealFullNodeIp;
            if (_snapshot != null)
            {
                CardNodeMain.Text = FormatNodeDisplay(_snapshot.NodeSummary);
            }
        }

        private void UpdateV2rayNValidationBadge(string path)
        {
            string trimmed = (path ?? "").Trim();
            bool hasCfg = !string.IsNullOrEmpty(trimmed) && File.Exists(Path.Combine(trimmed, @"binConfigs\config.json"));
            bool hasExe = !string.IsNullOrEmpty(trimmed) && File.Exists(Path.Combine(trimmed, "v2rayN.exe"));

            if (hasCfg)
            {
                V2rayNValidBadge.Background = (Brush)FindResource("SuccessBgBrush");
                V2rayNValidText.Foreground = (Brush)FindResource("SuccessTextBrush");
                V2rayNValidText.Text = LocalizationService.IsEnglish ? "Ready (config.json found)" : "已就绪 (含 config.json)";
            }
            else if (hasExe)
            {
                V2rayNValidBadge.Background = (Brush)FindResource("WarnBgBrush");
                V2rayNValidText.Foreground = (Brush)FindResource("WarnTextBrush");
                V2rayNValidText.Text = LocalizationService.IsEnglish ? "Exe Detected (Start v2rayN once)" : "已识别程序 (请先启动一次 v2rayN)";
            }
            else
            {
                V2rayNValidBadge.Background = new SolidColorBrush(Color.FromRgb(254, 226, 226));
                V2rayNValidText.Foreground = (Brush)FindResource("DangerBrush");
                V2rayNValidText.Text = LocalizationService.IsEnglish ? "v2rayN Directory Not Found" : "未找到 v2rayN 目录";
            }
        }

        private void V2rayNPathBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (_suppressUiEvents || _draftPolicy == null) return;
            _draftPolicy.V2rayNRoot = (V2rayNPathBox.Text ?? "").Trim();
            UpdateV2rayNValidationBadge(_draftPolicy.V2rayNRoot);
            UpdateFooterHintAndButtons();
        }

        private void BrowseV2rayNBtn_Click(object sender, RoutedEventArgs e)
        {
            using (var dlg = new Forms.FolderBrowserDialog
            {
                Description = "请选择 v2rayN 所在根目录（包含 v2rayN.exe 与 binConfigs 文件夹）",
                ShowNewFolderButton = false,
                SelectedPath = Directory.Exists(V2rayNPathBox.Text) ? V2rayNPathBox.Text : @"C:\"
            })
            {
                if (dlg.ShowDialog() == Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.SelectedPath))
                {
                    V2rayNPathBox.Text = dlg.SelectedPath;
                }
            }
        }

        private Action _pendingConfirmAction;
        private Action _pendingCancelAction;

        private void ShowNativeConfirmModal(
            string title,
            string message,
            Action onConfirm,
            Action onCancel = null,
            string okText = "确定",
            string cancelText = "取消",
            bool isDestructive = false,
            string subtitle = "AI-Net-Guard 原生操作确认",
            string icon = "⚠️")
        {
            ConfirmModalTitle.Text = title;
            ConfirmModalSubtitle.Text = subtitle;
            ConfirmModalMessage.Text = message;
            if (ConfirmModalIconPath != null)
            {
                if (isDestructive)
                {
                    ConfirmModalIconPath.Data = (Geometry)FindResource("IconTrash");
                    ConfirmModalIconPath.Stroke = (Brush)FindResource("DangerBrush");
                }
                else if (icon == "🛡️")
                {
                    ConfirmModalIconPath.Data = (Geometry)FindResource("IconShieldCheck");
                    ConfirmModalIconPath.Stroke = (Brush)FindResource("AccentBrush");
                }
                else if (icon == "🛟")
                {
                    ConfirmModalIconPath.Data = (Geometry)FindResource("IconLifebuoy");
                    ConfirmModalIconPath.Stroke = new SolidColorBrush(Color.FromRgb(217, 119, 6));
                }
                else
                {
                    ConfirmModalIconPath.Data = (Geometry)FindResource("IconAlertTriangle");
                    ConfirmModalIconPath.Stroke = new SolidColorBrush(Color.FromRgb(217, 119, 6));
                }
            }
            ConfirmModalOkBtn.Content = okText;
            ConfirmModalCancelBtn.Content = cancelText;
            ConfirmModalCancelBtn.Visibility = Visibility.Visible;

            if (isDestructive)
            {
                ConfirmModalIconBorder.Background = (TryFindResource("DangerBgBrush") as Brush) ?? new SolidColorBrush(Color.FromRgb(255, 241, 242));
                ConfirmModalIconBorder.BorderBrush = (TryFindResource("DangerBorderBrush") as Brush) ?? new SolidColorBrush(Color.FromRgb(254, 205, 211));
                ConfirmModalOkBtn.Background = new SolidColorBrush(Color.FromRgb(220, 38, 38));
                ConfirmModalOkBtn.BorderBrush = new SolidColorBrush(Color.FromRgb(185, 28, 28));
            }
            else
            {
                ConfirmModalIconBorder.Background = (TryFindResource("WarnBgBrush") as Brush) ?? new SolidColorBrush(Color.FromRgb(255, 248, 225));
                ConfirmModalIconBorder.BorderBrush = (TryFindResource("WarnBorderBrush") as Brush) ?? new SolidColorBrush(Color.FromRgb(255, 224, 130));
                ConfirmModalOkBtn.Background = (TryFindResource("AccentBrush") as Brush) ?? new SolidColorBrush(Color.FromRgb(0, 113, 227));
                ConfirmModalOkBtn.BorderBrush = (TryFindResource("AccentBrush") as Brush) ?? new SolidColorBrush(Color.FromRgb(0, 113, 227));
            }

            _pendingConfirmAction = onConfirm;
            _pendingCancelAction = onCancel;
            ConfirmModalOverlay.Visibility = Visibility.Visible;
        }

        private void ShowNativeAlertModal(
            string title,
            string message,
            Action onOk = null,
            string okText = "我知道了",
            bool isSuccess = false,
            string subtitle = "AI-Net-Guard 状态提示")
        {
            ConfirmModalTitle.Text = title;
            ConfirmModalSubtitle.Text = subtitle;
            ConfirmModalMessage.Text = message;
            ConfirmModalOkBtn.Content = okText;
            ConfirmModalCancelBtn.Visibility = Visibility.Collapsed;

            if (isSuccess)
            {
                ConfirmModalIconBorder.Background = (TryFindResource("SuccessBgBrush") as Brush) ?? new SolidColorBrush(Color.FromRgb(234, 247, 238));
                ConfirmModalIconBorder.BorderBrush = (TryFindResource("SuccessBorderBrush") as Brush) ?? new SolidColorBrush(Color.FromRgb(210, 242, 218));
                if (ConfirmModalIconPath != null)
                {
                    ConfirmModalIconPath.Data = (Geometry)FindResource("IconCheckCircle");
                    ConfirmModalIconPath.Stroke = (Brush)FindResource("SuccessTextBrush");
                }
                ConfirmModalOkBtn.Background = new SolidColorBrush(Color.FromRgb(22, 163, 74));
                ConfirmModalOkBtn.BorderBrush = new SolidColorBrush(Color.FromRgb(21, 128, 61));
            }
            else
            {
                ConfirmModalIconBorder.Background = (TryFindResource("WarnBgBrush") as Brush) ?? new SolidColorBrush(Color.FromRgb(255, 248, 225));
                ConfirmModalIconBorder.BorderBrush = (TryFindResource("WarnBorderBrush") as Brush) ?? new SolidColorBrush(Color.FromRgb(255, 224, 130));
                if (ConfirmModalIconPath != null)
                {
                    ConfirmModalIconPath.Data = (Geometry)FindResource("IconAlertTriangle");
                    ConfirmModalIconPath.Stroke = new SolidColorBrush(Color.FromRgb(217, 119, 6));
                }
                ConfirmModalOkBtn.Background = (TryFindResource("AccentBrush") as Brush) ?? new SolidColorBrush(Color.FromRgb(0, 113, 227));
                ConfirmModalOkBtn.BorderBrush = (TryFindResource("AccentBrush") as Brush) ?? new SolidColorBrush(Color.FromRgb(0, 113, 227));
            }

            _pendingConfirmAction = onOk;
            _pendingCancelAction = null;
            ConfirmModalOverlay.Visibility = Visibility.Visible;
        }

        private Task<bool> ShowNativeConfirmAsync(
            string title,
            string message,
            string okText = "确定",
            string cancelText = "取消",
            bool isDestructive = false,
            string subtitle = "AI-Net-Guard 操作确认",
            string icon = "⚠️")
        {
            var tcs = new TaskCompletionSource<bool>();
            ShowNativeConfirmModal(title, message,
                () => tcs.TrySetResult(true),
                () => tcs.TrySetResult(false),
                okText, cancelText, isDestructive, subtitle, icon);
            return tcs.Task;
        }

        private Task ShowNativeAlertAsync(
            string title,
            string message,
            string okText = "我知道了",
            bool isSuccess = false,
            string subtitle = "AI-Net-Guard 状态提示")
        {
            var tcs = new TaskCompletionSource<bool>();
            ShowNativeAlertModal(title, message,
                () => tcs.TrySetResult(true),
                okText, isSuccess, subtitle);
            return tcs.Task;
        }

        private void ConfirmModalOk_Click(object sender, RoutedEventArgs e)
        {
            ConfirmModalOverlay.Visibility = Visibility.Collapsed;
            var action = _pendingConfirmAction;
            _pendingConfirmAction = null;
            _pendingCancelAction = null;
            action?.Invoke();
        }

        private void ConfirmModalCancel_Click(object sender, RoutedEventArgs e)
        {
            ConfirmModalOverlay.Visibility = Visibility.Collapsed;
            var action = _pendingCancelAction;
            _pendingConfirmAction = null;
            _pendingCancelAction = null;
            action?.Invoke();
        }

        private void FeatureToggle_Changed(object sender, RoutedEventArgs e)
        {
            if (_suppressUiEvents || _draftPolicy == null) return;
            if (!(sender is CheckBox cb) || !(cb.Tag is string key)) return;

            bool newVal = cb.IsChecked == true;

            // Rule coordination 1: StrictNrptDoh warning & automatic LockPhysicalDns coupling via Native Modal
            if (string.Equals(key, "StrictNrptDoh", StringComparison.OrdinalIgnoreCase) && newVal && string.IsNullOrEmpty(_smokeTestOutDir))
            {
                ShowNativeConfirmModal(
                    "高级功能确认 — 严格全局 NRPT DoH",
                    "开启「严格系统级全局 DoH (NRPT 1.1.1.1)」后：\n\n" +
                    "• 全系统 DNS 将强制仅走 1.1.1.1 加密通道且禁止回退；\n" +
                    "• 一旦你在 v2rayN 中关闭 TUN 开关，国内网站也将无法解析域名（且酒店/校园网认证页可能无法弹出）。\n\n" +
                    "日常分流场景更建议保持此项关闭（使用 223.5.5.5 静态 DNS + TUN 劫持已实现 0 物理明文泄漏）。\n\n" +
                    "确定仍要开启严格全局 NRPT DoH 吗？",
                    onConfirm: () =>
                    {
                        _draftPolicy.StrictNrptDoh = true;
                        _draftPolicy.LockPhysicalDns = true;
                        _suppressUiEvents = true;
                        cb.IsChecked = true;
                        if (_toggleBoxes.TryGetValue("LockPhysicalDns", out CheckBox lockDnsCb))
                        {
                            lockDnsCb.IsChecked = true;
                        }
                        _suppressUiEvents = false;
                        UpdatePresetCardsHighlight();
                        UpdateFooterHintAndButtons();
                    },
                    onCancel: () =>
                    {
                        _suppressUiEvents = true;
                        cb.IsChecked = false;
                        _suppressUiEvents = false;
                    });
                return;
            }

            // Rule coordination 2: Cannot turn off LockPhysicalDns while StrictNrptDoh is ON
            if (string.Equals(key, "LockPhysicalDns", StringComparison.OrdinalIgnoreCase) && !newVal && _draftPolicy.StrictNrptDoh)
            {
                _draftPolicy.StrictNrptDoh = false;
                _suppressUiEvents = true;
                if (_toggleBoxes.TryGetValue("StrictNrptDoh", out CheckBox nrptCb))
                {
                    nrptCb.IsChecked = false;
                }
                _suppressUiEvents = false;
            }

            _draftPolicy.SetFlag(key, newVal);
            UpdatePresetCardsHighlight();
            UpdateFooterHintAndButtons();
        }

        private void ApplyPresetInteractive(string presetKey)
        {
            if (_isBusy || _draftPolicy == null) return;
            _draftPolicy.ApplyPreset(presetKey);

            _suppressUiEvents = true;
            try
            {
                foreach (var kv in _toggleBoxes)
                {
                    kv.Value.IsChecked = _draftPolicy.GetFlag(kv.Key);
                }
            }
            finally
            {
                _suppressUiEvents = false;
            }

            UpdatePresetCardsHighlight();
            UpdateFooterHintAndButtons();
        }

        private void PresetRecommendedCard_Click(object sender, MouseButtonEventArgs e) => ApplyPresetInteractive("Recommended");
        private void PresetStrictCard_Click(object sender, MouseButtonEventArgs e) => ApplyPresetInteractive("StrictLock");
        private void PresetCompatibleCard_Click(object sender, MouseButtonEventArgs e) => ApplyPresetInteractive("Compatible");
        private void ResetRecommendedBtn_Click(object sender, RoutedEventArgs e) => ApplyPresetInteractive("Recommended");

        private void UpdatePresetCardsHighlight()
        {
            bool deployed = _snapshot != null && _snapshot.IsDeployed;
            string active = _draftPolicy?.ComputePresetKey() ?? "Recommended";

            HighlightCard(PresetRecommendedCard, deployed && active == "Recommended");
            HighlightCard(PresetStrictCard, deployed && active == "StrictLock");
            HighlightCard(PresetCompatibleCard, deployed && active == "Compatible");

            if (PresetDescriptionText != null)
            {
                if (active == "StrictLock")
                {
                    PresetDescriptionText.Text = LocalizationService.T("PresetDescStrict");
                }
                else if (active == "Compatible")
                {
                    PresetDescriptionText.Text = LocalizationService.T("PresetDescCompatible");
                }
                else if (active == "Recommended")
                {
                    PresetDescriptionText.Text = LocalizationService.T("PresetDescRecommended");
                }
                else
                {
                    PresetDescriptionText.Text = LocalizationService.T("PresetDescCustom");
                }
            }
        }

        private static void HighlightCard(Border card, bool selected)
        {
            if (card == null) return;
            if (selected)
            {
                card.Background = Brushes.White;
                card.BorderThickness = new Thickness(0);
                card.Effect = new System.Windows.Media.Effects.DropShadowEffect
                {
                    BlurRadius = 3,
                    ShadowDepth = 1,
                    Opacity = 0.12,
                    Color = Colors.Black
                };
            }
            else
            {
                card.Background = Brushes.Transparent;
                card.BorderThickness = new Thickness(0);
                card.Effect = null;
            }
        }

        private enum StatusTone
        {
            Neutral,
            Success,
            Warning,
            Danger,
            Accent
        }

        private sealed class ApplyExitZeroOutcome
        {
            public StatusTone Tone { get; set; }
            public string BannerLabel { get; set; }
            public string LogSummary { get; set; }
        }

        private static void InspectApplyOutputLine(string line, ref bool incompleteBackupDnsSkip, ref bool pendingRestoreReadFailed)
        {
            if (string.IsNullOrEmpty(line)) return;
            if (line.Contains("SKIPPED DNS write on") ||
                line.Contains("SKIPPED Strict DoH DNS write on") ||
                line.Contains("PARTIAL_NOTICE: dns_backup_incomplete"))
            {
                incompleteBackupDnsSkip = true;
            }
            if (line.Contains("PARTIAL_NOTICE: pending_restore_read_failed"))
            {
                pendingRestoreReadFailed = true;
            }
        }

        private static ApplyExitZeroOutcome ResolveApplyExitZeroOutcome(bool incompleteBackupDnsSkip, bool pendingRestoreReadFailed, bool english, string elapsed)
        {
            string stamp = DateTime.Now.ToString("HH:mm:ss");
            if (incompleteBackupDnsSkip && pendingRestoreReadFailed)
            {
                return new ApplyExitZeroOutcome
                {
                    Tone = StatusTone.Warning,
                    BannerLabel = english
                        ? "Policy applied, but some adapters kept existing DNS due to incomplete original backup, and pending-adapter-restore.json could not be read. Check the log."
                        : "配置已应用，部分网卡因原始备份不完整而保留现有 DNS，且 pending-adapter-restore.json 读取失败，请查看日志。",
                    LogSummary = english
                        ? $"========== [{stamp}] Policy applied with partial warnings (exit=0, elapsed {elapsed}): some adapters kept existing DNS due to incomplete original backup, and pending-adapter-restore.json could not be read. Check the log =========="
                        : $"========== [{stamp}] 配置已应用但存在部分告警 (exit=0, 耗时 {elapsed})：部分网卡因原始备份不完整而保留现有 DNS，且 pending-adapter-restore.json 读取失败，请查看日志 =========="
                };
            }
            if (incompleteBackupDnsSkip)
            {
                return new ApplyExitZeroOutcome
                {
                    Tone = StatusTone.Warning,
                    BannerLabel = english
                        ? "Policy applied, but some adapters kept existing DNS due to incomplete original backup. Check the log."
                        : "配置已应用，部分网卡因原始备份不完整而保留现有 DNS，请查看日志。",
                    LogSummary = english
                        ? $"========== [{stamp}] Policy applied with partial warnings (exit=0, elapsed {elapsed}): some adapters kept existing DNS due to incomplete original backup. Check the log =========="
                        : $"========== [{stamp}] 配置已应用但存在部分告警 (exit=0, 耗时 {elapsed})：部分网卡因原始备份不完整而保留现有 DNS，请查看日志 =========="
                };
            }
            if (pendingRestoreReadFailed)
            {
                return new ApplyExitZeroOutcome
                {
                    Tone = StatusTone.Warning,
                    BannerLabel = english
                        ? "Policy applied, but pending-adapter-restore.json could not be read. Inspect pending-adapter-restore.json in the log."
                        : "配置已应用，但 pending-adapter-restore.json 读取失败。请查看日志并检查 pending-adapter-restore.json。",
                    LogSummary = english
                        ? $"========== [{stamp}] Policy applied with partial warnings (exit=0, elapsed {elapsed}): pending-adapter-restore.json could not be read. Inspect pending-adapter-restore.json in the log =========="
                        : $"========== [{stamp}] 配置已应用但存在部分告警 (exit=0, 耗时 {elapsed})：pending-adapter-restore.json 读取失败，请查看日志 =========="
                };
            }
            return new ApplyExitZeroOutcome
            {
                Tone = StatusTone.Success,
                BannerLabel = english ? "Guard policy applied successfully" : "防护配置已成功应用并写入系统内核",
                LogSummary = english
                    ? $"========== [{stamp}] Policy applied successfully (exit=0, elapsed {elapsed}) =========="
                    : $"========== [{stamp}] 配置应用成功 (exit=0, 耗时 {elapsed}) =========="
            };
        }

        private void SetFooterStatusPill(string shortText, string tooltip, StatusTone tone)
        {
            if (FooterHintText == null || FooterStatusBorder == null || FooterStatusDot == null) return;

            FooterHintText.Text = shortText;
            FooterStatusBorder.ToolTip = string.IsNullOrEmpty(tooltip) ? shortText : tooltip;

            switch (tone)
            {
                case StatusTone.Success:
                    FooterStatusBorder.Background = (Brush)FindResource("SuccessBgBrush");
                    FooterStatusBorder.BorderBrush = (Brush)FindResource("SuccessBorderBrush");
                    FooterStatusDot.Fill = (Brush)FindResource("SuccessBrush");
                    FooterHintText.Foreground = (Brush)FindResource("SuccessTextBrush");
                    break;
                case StatusTone.Warning:
                    FooterStatusBorder.Background = (Brush)FindResource("WarnBgBrush");
                    FooterStatusBorder.BorderBrush = (Brush)FindResource("WarnBorderBrush");
                    FooterStatusDot.Fill = (Brush)FindResource("WarnBrush");
                    FooterHintText.Foreground = (Brush)FindResource("WarnTextBrush");
                    break;
                case StatusTone.Danger:
                    FooterStatusBorder.Background = new SolidColorBrush(Color.FromArgb(28, 220, 38, 38));
                    FooterStatusBorder.BorderBrush = new SolidColorBrush(Color.FromArgb(90, 239, 68, 68));
                    FooterStatusDot.Fill = (Brush)FindResource("DangerBrush");
                    FooterHintText.Foreground = (Brush)FindResource("DangerBrush");
                    break;
                case StatusTone.Accent:
                    FooterStatusBorder.Background = new SolidColorBrush(Color.FromArgb(24, 0, 113, 227));
                    FooterStatusBorder.BorderBrush = new SolidColorBrush(Color.FromArgb(80, 0, 113, 227));
                    FooterStatusDot.Fill = (Brush)FindResource("AccentBrush");
                    FooterHintText.Foreground = (Brush)FindResource("AccentBrush");
                    break;
                default:
                    FooterStatusBorder.Background = new SolidColorBrush(Color.FromRgb(245, 245, 247));
                    FooterStatusBorder.BorderBrush = (Brush)FindResource("CardBorderBrush");
                    FooterStatusDot.Fill = (Brush)FindResource("TextMutedBrush");
                    FooterHintText.Foreground = (Brush)FindResource("TextSecondaryBrush");
                    break;
            }
        }

        private void UpdateFooterHintAndButtons()
        {
            if (_isBusy) return;

            bool deployed = _snapshot != null && _snapshot.IsDeployed;
            UninstallBtn.IsEnabled = true;
            RegressionBtn.IsEnabled = true;

            int diffs = _draftPolicy != null ? _draftPolicy.CountDifferences(_appliedPolicy) : 0;
            if (!deployed)
            {
                ApplyBtn.Content = diffs > 0
                    ? (LocalizationService.IsEnglish ? $"Initial Deploy Guard ({diffs} items)" : $"首次一键部署防护 ({diffs} 项)")
                    : (LocalizationService.IsEnglish ? "Initial Deploy Guard" : "首次一键部署防护");
                if (diffs > 0)
                {
                    SetFooterStatusPill(
                        LocalizationService.IsEnglish ? $"Ready to deploy ({diffs})" : $"待部署 ({diffs} 项)",
                        LocalizationService.IsEnglish ? $"{diffs} features selected. Click deploy to write to Windows kernel." : $"已勾选 {diffs} 项防护，点击右侧按钮立即部署到 Windows 内核",
                        StatusTone.Accent);
                }
                else
                {
                    SetFooterStatusPill(
                        LocalizationService.IsEnglish ? "Not deployed" : "未部署防护",
                        LocalizationService.IsEnglish ? "Not deployed. Choose a preset or toggle features above." : "当前未部署防护（所有开关已关闭）· 可选择上方预设或勾选功能后部署",
                        StatusTone.Neutral);
                }
            }
            else if (diffs > 0)
            {
                ApplyBtn.Content = LocalizationService.IsEnglish ? $"Apply Changes ({diffs} items)" : $"应用配置更改 ({diffs} 项)";
                SetFooterStatusPill(
                    LocalizationService.IsEnglish ? $"{diffs} changes pending" : $"有 {diffs} 项待同步修改",
                    LocalizationService.IsEnglish ? $"{diffs} changes pending. Click to synchronize with Windows kernel and self-healing policies." : $"已修改 {diffs} 项功能设置，点击右侧按钮立即同步到 Windows 内核与后台自愈策略",
                    StatusTone.Warning);
            }
            else
            {
                ApplyBtn.Content = LocalizationService.IsEnglish ? "Verify & Re-Apply Policy" : "重新校验并应用配置";
                SetFooterStatusPill(
                    LocalizationService.IsEnglish ? "Static guard active" : "内核静态防护运行中",
                    LocalizationService.IsEnglish ? "System security policy active (static kernel protection holding)" : "当前系统已激活所选防护策略 (内核静态防护运行中)",
                    StatusTone.Success);
            }
        }

        private bool EnsureAdminOrPromptElevate()
        {
            if (SystemProbeService.IsCurrentProcessAdmin()) return true;

            ShowNativeConfirmModal(
                "需要管理员权限 (UAC)",
                "修改 Windows 内核防火墙、DNS 与系统计划任务需要管理员权限。\n\n是否以管理员身份重新启动 AI-Net-Guard？",
                () =>
                {
                    try
                    {
                        string exePath = Process.GetCurrentProcess().MainModule?.FileName;
                        if (!string.IsNullOrEmpty(exePath))
                        {
                            Process.Start(new ProcessStartInfo
                            {
                                FileName = exePath,
                                UseShellExecute = true,
                                Verb = "runas"
                            });
                            Application.Current.Shutdown();
                        }
                    }
                    catch (Exception ex)
                    {
                        ShowNativeAlertModal("提示", "提升权限已取消: " + ex.Message);
                    }
                },
                null,
                okText: "立即提升权限",
                cancelText: "取消",
                icon: "🛡️");

            return false;
        }


        private void SetBusy(bool busy, string statusText = "", BusyOperationKind opKind = BusyOperationKind.None)
        {
            _isBusy = busy;
            ApplyBtn.IsEnabled = !busy;
            UninstallBtn.IsEnabled = !busy && (_snapshot != null && (_snapshot.IsDeployed || _snapshot.BaselineExists));
            RegressionBtn.IsEnabled = !busy && (_snapshot != null && _snapshot.IsDeployed);
            LeakCheckBtn.IsEnabled = !busy;
            RefreshBtn.IsEnabled = !busy;
            RescueBtn.IsEnabled = !busy;
            SyncNodeNowBtn.IsEnabled = !busy;
            if (SyncCandidatesBtn != null) SyncCandidatesBtn.IsEnabled = !busy;
            ClearSysProxyBtn.IsEnabled = !busy;
            BrowseV2rayNBtn.IsEnabled = !busy;
            V2rayNPathBox.IsEnabled = !busy;
            ResetRecommendedBtn.IsEnabled = !busy;

            foreach (CheckBox cb in _toggleBoxes.Values)
            {
                cb.IsEnabled = !busy;
            }

            if (busy)
            {
                _busyCompletedTone = StatusTone.Neutral;
                _busyOpKind = opKind;
                _busyFinished = false;
                _lastBusyClock = "";
                _busyStageLabel = string.IsNullOrWhiteSpace(statusText)
                    ? (LocalizationService.IsEnglish ? "Working..." : "正在执行...")
                    : statusText.Trim();
                _busyProgressPercent = 5;
                _busyStopwatch = Stopwatch.StartNew();

                if (BusyProgressPanel != null)
                {
                    BusyProgressPanel.BeginAnimation(UIElement.OpacityProperty, null);
                    BusyProgressScale?.BeginAnimation(ScaleTransform.ScaleYProperty, null);
                    BusyProgressPanel.Visibility = Visibility.Visible;
                    if (string.IsNullOrEmpty(_smokeTestOutDir))
                    {
                        BusyProgressPanel.Opacity = 0;
                        if (BusyProgressScale != null) BusyProgressScale.ScaleY = 0;
                        var fadeIn = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(180))
                        {
                            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                        };
                        var expandY = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(180))
                        {
                            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                        };
                        BusyProgressPanel.BeginAnimation(UIElement.OpacityProperty, fadeIn);
                        BusyProgressScale?.BeginAnimation(ScaleTransform.ScaleYProperty, expandY);
                    }
                    else
                    {
                        BusyProgressPanel.Opacity = 1;
                        if (BusyProgressScale != null) BusyProgressScale.ScaleY = 1;
                    }
                }
                ApplyBusyProgressTone(StatusTone.Accent);
                if (BusyProgressBar != null)
                {
                    BusyProgressBar.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, null);
                    BusyProgressBar.IsIndeterminate = false;
                    BusyProgressBar.Value = 5;
                }

                if (_busyElapsedTimer == null)
                {
                    _busyElapsedTimer = new DispatcherTimer(DispatcherPriority.Render) { Interval = TimeSpan.FromMilliseconds(200) };
                    _busyElapsedTimer.Tick += (_, __) =>
                    {
                        if (!_isBusy || _busyFinished) return;
                        string nowClock = FormatElapsedClock(_busyStopwatch != null ? _busyStopwatch.Elapsed : TimeSpan.Zero);
                        if (!string.Equals(nowClock, _lastBusyClock, StringComparison.Ordinal))
                        {
                            RenderBusyProgressUi();
                        }
                    };
                }
                _busyElapsedTimer.Start();
                RenderBusyProgressUi();
            }
            else
            {
                _busyElapsedTimer?.Stop();
                _busyStopwatch?.Stop();
                _busyCompletedTone = StatusTone.Neutral;
                _busyOpKind = BusyOperationKind.None;
                _busyFinished = false;
                _busyStageLabel = "";
                _lastBusyClock = "";
                _busyProgressPercent = null;
                if (BusyProgressBar != null)
                {
                    BusyProgressBar.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, null);
                    BusyProgressBar.IsIndeterminate = false;
                    BusyProgressBar.Value = 0;
                }
                if (BusyProgressPanel != null)
                {
                    BusyProgressPanel.BeginAnimation(UIElement.OpacityProperty, null);
                    BusyProgressScale?.BeginAnimation(ScaleTransform.ScaleYProperty, null);
                    BusyProgressPanel.Opacity = 1;
                    if (BusyProgressScale != null) BusyProgressScale.ScaleY = 1;
                    BusyProgressPanel.Visibility = Visibility.Collapsed;
                }
                UpdateFooterHintAndButtons();
            }
        }

        private static int GetBusyDismissHoldMs(bool afterModal, StatusTone completedTone, bool isSmokeTest)
        {
            if (isSmokeTest) return 40;
            if (afterModal) return 380;
            if (completedTone == StatusTone.Warning || completedTone == StatusTone.Danger) return 3200;
            return 750;
        }

        private async Task DismissBusyProgressAsync(bool afterModal = false)
        {
            if (!_isBusy || BusyProgressPanel == null || BusyProgressPanel.Visibility != Visibility.Visible) return;

            int holdMs = GetBusyDismissHoldMs(afterModal, _busyCompletedTone, !string.IsNullOrEmpty(_smokeTestOutDir));
            if (holdMs > 0)
            {
                await Task.Delay(holdMs);
            }

            if (!_isBusy || BusyProgressPanel == null || BusyProgressPanel.Visibility != Visibility.Visible) return;

            int collapseMs = !string.IsNullOrEmpty(_smokeTestOutDir) ? 60 : 240;
            var ease = new CubicEase { EasingMode = EasingMode.EaseInOut };
            var fadeOut = new DoubleAnimation
            {
                To = 0,
                Duration = TimeSpan.FromMilliseconds(collapseMs),
                EasingFunction = ease
            };
            var shrinkY = new DoubleAnimation
            {
                To = 0,
                Duration = TimeSpan.FromMilliseconds(collapseMs),
                EasingFunction = ease
            };
            BusyProgressPanel.BeginAnimation(UIElement.OpacityProperty, fadeOut);
            BusyProgressScale?.BeginAnimation(ScaleTransform.ScaleYProperty, shrinkY);
            await Task.Delay(collapseMs + 20);
        }

        private void CompleteBusyTask(StatusTone tone, string finishedLabel)
        {
            if (!_isBusy) return;
            _busyCompletedTone = tone;
            _busyFinished = true;
            _busyElapsedTimer?.Stop();
            _busyStopwatch?.Stop();
            _busyProgressPercent = 100;
            if (!string.IsNullOrWhiteSpace(finishedLabel))
            {
                _busyStageLabel = finishedLabel.Trim();
            }

            ApplyBusyProgressTone(tone);
            if (BusyProgressBar != null)
            {
                BusyProgressBar.IsIndeterminate = false;
                AnimateBusyProgressTo(100);
            }
            RenderBusyProgressUi(tone);
        }

        private void ApplyBusyProgressTone(StatusTone tone)
        {
            Brush brush;
            switch (tone)
            {
                case StatusTone.Success:
                    brush = (Brush)FindResource("SuccessBrush");
                    break;
                case StatusTone.Warning:
                    brush = (Brush)FindResource("WarnBrush");
                    break;
                case StatusTone.Danger:
                    brush = (Brush)FindResource("DangerBrush");
                    break;
                default:
                    brush = (Brush)FindResource("AccentBrush");
                    break;
            }
            if (BusyProgressBar != null) BusyProgressBar.Foreground = brush;
            if (BusyProgressDot != null) BusyProgressDot.Fill = brush;
            if (BusyProgressMetaText != null) BusyProgressMetaText.Foreground = brush;
        }

        private void AnimateBusyProgressTo(double targetValue)
        {
            if (BusyProgressBar == null) return;
            double clamped = Math.Max(0, Math.Min(100, targetValue));
            var anim = new DoubleAnimation
            {
                To = clamped,
                Duration = TimeSpan.FromMilliseconds(220),
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            };
            BusyProgressBar.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, anim);
        }

        private static string FormatElapsedClock(TimeSpan elapsed)
        {
            int totalSec = Math.Max(0, (int)elapsed.TotalSeconds);
            int mins = totalSec / 60;
            int secs = totalSec % 60;
            return $"{mins:D2}:{secs:D2}";
        }

        private void RenderBusyProgressUi(StatusTone? overridePillTone = null)
        {
            if (!_isBusy) return;
            TimeSpan elapsed = _busyStopwatch != null ? _busyStopwatch.Elapsed : TimeSpan.Zero;
            string clock = FormatElapsedClock(elapsed);
            _lastBusyClock = clock;
            bool en = LocalizationService.IsEnglish;

            if (BusyProgressStageText != null)
            {
                BusyProgressStageText.Text = _busyStageLabel;
            }
            if (BusyProgressMetaText != null)
            {
                if (_busyProgressPercent.HasValue)
                {
                    BusyProgressMetaText.Text = $"{_busyProgressPercent.Value}% · {clock}";
                }
                else
                {
                    BusyProgressMetaText.Text = (en ? "Waiting" : "等待中") + $" · {clock}";
                }
            }

            if (_busyFinished)
            {
                StatusTone pillTone = overridePillTone ?? StatusTone.Success;
                string donePill = (en ? "Done" : "已完成") + $" · {clock}";
                SetFooterStatusPill(donePill, _busyStageLabel + $" ({clock})", pillTone);
            }
            else
            {
                string runPill = _busyProgressPercent.HasValue
                    ? (en ? $"Running {_busyProgressPercent.Value}%" : $"执行中 {_busyProgressPercent.Value}%")
                    : (en ? "Waiting lock..." : "等待写锁...");
                SetFooterStatusPill(runPill, _busyStageLabel + $" · {clock}", StatusTone.Accent);
            }
        }

        private void UpdateBusyProgressFromLog(string line)
        {
            if (!_isBusy || _busyFinished || string.IsNullOrWhiteSpace(line)) return;

            bool en = LocalizationService.IsEnglish;
            int? nextPct = null;
            string nextStage = null;
            bool indeterminate = false;

            if (line.IndexOf("等待全局写入锁释放", StringComparison.Ordinal) >= 0)
            {
                indeterminate = true;
                nextStage = en ? "Waiting for background self-healing lock..." : "检测到后台自愈正在同步，等待全局写入锁释放...";
            }
            else if (line.IndexOf("[载荷引擎]", StringComparison.Ordinal) >= 0)
            {
                nextPct = 12;
                nextStage = en ? "Engine scripts ready" : "引擎脚本校验就绪";
            }
            else
            {
                switch (_busyOpKind)
                {
                    case BusyOperationKind.ApplyPolicy:
                        if (line.IndexOf("applying firewall & routing boundary policy", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 22;
                            nextStage = en ? "Applying firewall & routing boundary..." : "正在应用防火墙与分流边界策略...";
                        }
                        else if (line.IndexOf("applying DNS & leak-shield policy", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 36;
                            nextStage = en ? "Applying DNS, Chrome privacy & WebRTC shield..." : "正在应用 DNS、浏览器隐私与 WebRTC 防泄漏...";
                        }
                        else if (line.IndexOf("applying IPv6 & dual-stack precedence policy", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 50;
                            nextStage = en ? "Applying IPv6 & dual-stack precedence..." : "正在应用 IPv6 与双栈优先级策略...";
                        }
                        else if (line.IndexOf("synchronizing proxy node", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 64;
                            nextStage = en ? "Synchronizing multi-core proxy node rules..." : "正在同步代理节点与多核伴生防火墙规则...";
                        }
                        else if (line.IndexOf("synchronizing active guard state", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 78;
                            nextStage = en ? "Synchronizing guard state, ACL & self-healing tasks..." : "正在同步防泄漏状态、目录 ACL 与事件自愈任务...";
                        }
                        else if (line.IndexOf("enforcing AutoSystemProxy", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 90;
                            nextStage = en ? "Configuring automatic Windows system proxy..." : "正在配置 Windows 自动系统代理...";
                        }
                        else if (line.IndexOf("[SUCCESS]", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 98;
                            nextStage = en ? "Refreshing live dashboard..." : "配置写入完成，正在刷新仪表盘...";
                        }
                        break;

                    case BusyOperationKind.SyncCandidates:
                        if (line.IndexOf("scanning v2rayN database", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 22;
                            nextStage = en ? "Starting candidate node refresh..." : "正在启动候选节点扫描引擎...";
                        }
                        else if (line.IndexOf("loading active firewall rules", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 34;
                            nextStage = en ? "Loading active Windows firewall rules..." : "正在加载当前防火墙节点规则...";
                        }
                        else if (line.IndexOf("reading v2rayN database and resolving candidate domains", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 46;
                            nextStage = en ? "Resolving candidate node domains in parallel (DoH)..." : "正在 12 并发 DoH 解析全部候选节点域名...";
                        }
                        else if (line.IndexOf("candidate scan complete:", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 72;
                            nextStage = en ? "Domain scan complete, syncing candidate firewall rules..." : "域名解析完成，正在写入候选白名单防火墙规则...";
                        }
                        else if (line.IndexOf("AI-Guard-Allow-Candidates-* updated", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 86;
                            nextStage = en ? "Candidate rules updated, checking foreign-block exemptions..." : "候选规则已更新，正在同步物理口海外阻断豁免...";
                        }
                        else if (line.IndexOf("refreshing physical-NIC foreign block", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 line.IndexOf("AI-Guard-Block-Foreign-Physical updated", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 94;
                            nextStage = en ? "Finalizing physical-NIC foreign-block exemptions..." : "正在完成物理口海外阻断豁免同步...";
                        }
                        break;

                    case BusyOperationKind.SyncNode:
                        if (line.IndexOf("forcing immediate proxy node", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 25;
                            nextStage = en ? "Reading active v2rayN config.json..." : "正在解析当前 v2rayN 活跃节点配置...";
                        }
                        else if (line.IndexOf("loading active firewall rules", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 48;
                            nextStage = en ? "Updating proxy node firewall rules..." : "正在更新当前节点与多核防火墙规则...";
                        }
                        else if (line.IndexOf("allowed IPs:", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 75;
                            nextStage = en ? "Applying active node & /32 route rules..." : "正在写入放行 IP 与 /32 路由规则...";
                        }
                        else if (line.IndexOf("AI-Guard-Block-Foreign-Physical updated", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 94;
                            nextStage = en ? "Finalizing node synchronization..." : "正在收尾校验节点放行状态...";
                        }
                        break;

                    case BusyOperationKind.Regression:
                        if (line.IndexOf("--- 1. static state", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 14;
                            nextStage = en ? "[1/7] Auditing static firewall, DNS, IPv6 & browser policies..." : "[1/7] 正在检查静态防火墙、DNS、IPv6 与浏览器策略...";
                        }
                        else if (line.IndexOf("--- 2. task health", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 28;
                            nextStage = en ? "[2/7] Verifying event tasks & zero-RAM footprint..." : "[2/7] 正在检查后台事件自愈任务与零常驻内存...";
                        }
                        else if (line.IndexOf("--- 3. functional", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 42;
                            nextStage = en ? "[3/7] Probing physical NIC direct block & TUN datapath..." : "[3/7] 正在探测物理网卡直连阻断与 TUN 数据面...";
                        }
                        else if (line.IndexOf("--- 4. WFP", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 56;
                            nextStage = en ? "[4/7] Auditing Windows Filtering Platform (WFP) filters..." : "[4/7] 正在审计 Windows WFP 内核过滤器...";
                        }
                        else if (line.IndexOf("--- 5. DNS capture", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 70;
                            nextStage = en ? "[5/7] Running live 10s DNS packet-capture leak check..." : "[5/7] 正在执行 10 秒实机 DNS 抓包防泄漏验证...";
                        }
                        else if (line.IndexOf("--- 6. Proxy core direct egress", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 84;
                            nextStage = en ? "[6/7] Verifying proxy core direct CN whitelist egress..." : "[6/7] 正在验证代理核心国内白名单直连出站...";
                        }
                        else if (line.IndexOf("--- 7. geoip failure drill", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 92;
                            nextStage = en ? "[7/7] Running corrupt GeoIP fail-closed drill..." : "[7/7] 正在执行 GeoIP 损坏 Fail-Closed 安全演练...";
                        }
                        else if (line.IndexOf("=== RESULT:", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 98;
                            nextStage = en ? "Summarizing regression report..." : "全链路体检完成，正在汇总报告...";
                        }
                        break;

                    case BusyOperationKind.LeakCheck:
                        if (line.IndexOf("WebRTC physical NIC", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 25;
                            nextStage = en ? "Checking firewall & WebRTC rules..." : "正在校验防火墙与 WebRTC 阻断规则...";
                        }
                        else if (line.IndexOf("Windows mDNS", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 45;
                            nextStage = en ? "Checking browser DoH & Windows mDNS..." : "正在校验浏览器 DoH 与 mDNS 状态...";
                        }
                        else if (line.IndexOf("Active TUN Adapter", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 line.IndexOf("No active TUN", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 62;
                            nextStage = en ? "Probing direct physical NIC TCP & STUN UDP block..." : "正在执行物理网卡直连 TCP 与 STUN UDP 阻断实测...";
                        }
                        else if (line.IndexOf("--- Proxy / TUN Datapath Check", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 80;
                            nextStage = en ? "Probing domestic & overseas AI connectivity..." : "正在探测国内外与 AI 服务连通性...";
                        }
                        else if (line.IndexOf("--- 4b. Egress identity", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 92;
                            nextStage = en ? "Checking domestic vs overseas egress split..." : "正在核对国内外出口分流状态...";
                        }
                        break;

                    case BusyOperationKind.Uninstall:
                        if (line.IndexOf("removed scheduled task", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            line.IndexOf("terminated watchdog", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 24;
                            nextStage = en ? "Removing background tasks..." : "正在清理后台自愈计划任务...";
                        }
                        else if (line.IndexOf("importing firewall backup", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 line.IndexOf("firewall baseline imported", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 46;
                            nextStage = en ? "Restoring Windows firewall baseline..." : "正在还原 Windows 防火墙基线...";
                        }
                        else if (line.IndexOf("re-enabling", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 68;
                            nextStage = en ? "Re-enabling original outbound allow rules..." : "正在恢复原有出站放行规则...";
                        }
                        else if (line.IndexOf("DNS", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 line.IndexOf("IPv6", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 line.IndexOf("browser", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 84;
                            nextStage = en ? "Restoring DNS, IPv6 & browser policies..." : "正在还原 DNS、IPv6 与浏览器策略...";
                        }
                        break;

                    case BusyOperationKind.ToggleSysProxy:
                        if (line.IndexOf("system proxy", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            nextPct = 70;
                            nextStage = en ? "Refreshing WinINET & v2rayN proxy settings..." : "正在同步 WinINET 与 v2rayN 系统代理设置...";
                        }
                        break;

                    case BusyOperationKind.Rescue:
                        nextPct = Math.Min(92, (_busyProgressPercent ?? 15) + 12);
                        break;
                }
            }

            if (indeterminate)
            {
                _busyProgressPercent = null;
                if (BusyProgressBar != null)
                {
                    BusyProgressBar.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, null);
                    BusyProgressBar.IsIndeterminate = true;
                }
            }
            else if (nextPct.HasValue)
            {
                int val = Math.Max(_busyProgressPercent ?? 5, nextPct.Value);
                _busyProgressPercent = val;
                if (BusyProgressBar != null)
                {
                    BusyProgressBar.IsIndeterminate = false;
                    AnimateBusyProgressTo(val);
                }
            }

            if (!string.IsNullOrEmpty(nextStage))
            {
                _busyStageLabel = nextStage;
                RenderBusyProgressUi();
            }
        }

        private void ExpandConsole()
        {
            ConsoleBodyBorder.Visibility = Visibility.Visible;
            ToggleConsoleBtn.Content = "▼ 实时执行输出控制台（点击折叠）";
        }

        private void AppendLog(string line)
        {
            if (line == null) return;
            Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() =>
            {
                if (LogTextBox.Text.Length > 0)
                {
                    LogTextBox.AppendText(Environment.NewLine);
                }
                LogTextBox.AppendText(line);
                LogTextBox.ScrollToEnd();
                UpdateBusyProgressFromLog(line);
            }));
        }

                private static string GetScriptPath(string scriptName)
        {
            string sub = Path.Combine(DefaultInstallRoot, "scripts", scriptName);
            if (File.Exists(sub)) return sub;
            return Path.Combine(DefaultInstallRoot, scriptName);
        }

private async void ApplyBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_isBusy) return;
            if (!EnsureAdminOrPromptElevate()) return;

            string v2Root = (V2rayNPathBox.Text ?? "").Trim();
            bool isFresh = _snapshot == null || !_snapshot.BaselineExists;
            if (isFresh)
            {
                if (!File.Exists(Path.Combine(v2Root, @"binConfigs\config.json")))
                {
                    await ShowNativeAlertAsync(
                        "前置条件提示",
                        "未在所选目录找到 v2rayN 配置文件：\n" + Path.Combine(v2Root, @"binConfigs\config.json") + "\n\n" +
                        "请先选择正确的 v2rayN 目录，并在 v2rayN 中开启一次「启用 Tun」以生成虚拟网卡和节点配置。",
                        okText: "我知道了",
                        isSuccess: false,
                        subtitle: "缺少 v2rayN 运行配置");
                    return;
                }
            }

            ExpandConsole();
            SetBusy(true, LocalizationService.IsEnglish ? "Preparing engine payload & applying guard policy..." : "正在校验引擎组件并应用所选防护策略...", BusyOperationKind.ApplyPolicy);
            AppendLog($"========== [{DateTime.Now:HH:mm:ss}] " + (LocalizationService.IsEnglish ? "Applying AI-Net-Guard v5.10.9 Guard Policy..." : "开始应用 AI-Net-Guard v5.10.9 防护配置...") + " ==========");

            try
            {
                _draftPolicy.V2rayNRoot = v2Root;
                string pendingPolicyPath = Path.Combine(DefaultInstallRoot, @"backup\guard-policy.pending.json");
                await Task.Run(() =>
                {
                    PayloadAndRunnerService.ExtractEmbeddedPayload(DefaultInstallRoot, AppendLog);
                    _draftPolicy.SaveToFile(pendingPolicyPath);
                });

                string applyScript = GetScriptPath("14-apply-policy.ps1");
                var args = new List<string> { "-Root", DefaultInstallRoot, "-PolicyPath", pendingPolicyPath };
                if (!string.IsNullOrWhiteSpace(v2Root))
                {
                    args.Add("-V2rayNRoot");
                    args.Add(v2Root);
                }

                bool incompleteBackupDnsSkip = false;
                bool pendingRestoreReadFailed = false;
                Action<string> applyOnLine = line =>
                {
                    AppendLog(line);
                    InspectApplyOutputLine(line, ref incompleteBackupDnsSkip, ref pendingRestoreReadFailed);
                };

                int code = await PayloadAndRunnerService.RunPowerShellScriptAsync(applyScript, args, applyOnLine);
                await RefreshDashboardAsync(reloadPolicy: true);

                if (code == 0)
                {
                    string elapsed = FormatElapsedClock(_busyStopwatch?.Elapsed ?? TimeSpan.Zero);
                    ApplyExitZeroOutcome outcome = ResolveApplyExitZeroOutcome(incompleteBackupDnsSkip, pendingRestoreReadFailed, LocalizationService.IsEnglish, elapsed);
                    CompleteBusyTask(outcome.Tone, outcome.BannerLabel);
                    AppendLog(outcome.LogSummary);
                    await DismissBusyProgressAsync(afterModal: false);
                }
                else
                {
                    AppendLog($"========== [{DateTime.Now:HH:mm:ss}] 执行结束 (exit={code}) ==========");
                    bool english = LocalizationService.IsEnglish;
                    string details;
                    if (code == 6)
                    {
                        details = english
                            ? "Baseline integrity check failed (exit=6): baseline.json references missing or corrupted backup file(s). Refused to overwrite the baseline or treat this host as a fresh install. Inspect candidate backup files in the console log."
                            : "基线完整性校验失败 (exit=6)：baseline.json 指向的原始备份文件缺失或已损坏。系统已拒绝覆写基线或按首次安装处理，请在控制台日志中查看缺失项与候选备份文件。";
                    }
                    else if (code == 4)
                    {
                        string expTxt = _snapshot != null && _snapshot.PendingRollbackExpiresAt.HasValue
                            ? _snapshot.PendingRollbackExpiresAt.Value.ToString("HH:mm:ss")
                            : "";
                        details = english
                            ? $"Connectivity verification failed (exit=4). {(string.IsNullOrEmpty(expTxt) ? "Check rollback timer status in the console." : $"Auto-rollback safety timer remains armed until {expTxt}.")}"
                            : $"连通性验证未通过 (exit=4)。{(string.IsNullOrEmpty(expTxt) ? "请在控制台确认回滚定时任务状态。" : $"自动回滚安全定时任务保持武装（预计触发时间 {expTxt}）。")}";
                    }
                    else
                    {
                        details = english
                            ? $"Policy application failed (exit={code}). Review the console log and backup\\last-apply-steps.json for the failed step(s) and retry guidance."
                            : $"策略应用失败 (exit={code})。请在控制台日志或 backup\\last-apply-steps.json 中查看失败步骤、当前状态与重试建议。";
                    }
                    CompleteBusyTask(StatusTone.Danger, english ? $"Policy apply failed (exit={code})" : $"策略应用失败 (exit={code})");
                    await ShowNativeAlertAsync(
                        english ? "Policy application failed" : "策略应用失败",
                        details,
                        okText: english ? "OK" : "我知道了",
                        isSuccess: false,
                        subtitle: english ? "Application report" : "应用执行报告");
                    await DismissBusyProgressAsync(afterModal: true);
                }
            }
            catch (Exception ex)
            {
                CompleteBusyTask(StatusTone.Danger, LocalizationService.IsEnglish ? "Policy apply failed" : "应用策略发生异常");
                AppendLog("[异常] " + ex.Message);
                await ShowNativeAlertAsync(
                    "应用策略异常",
                    "应用策略时发生异常：\n" + ex.Message,
                    okText: "关闭",
                    isSuccess: false,
                    subtitle: "执行异常");
                await DismissBusyProgressAsync(afterModal: true);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async void SyncNodeNowBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_isBusy) return;
            if (!EnsureAdminOrPromptElevate()) return;

            ExpandConsole();
            SetBusy(true, LocalizationService.IsEnglish ? "Synchronizing active proxy node & ports..." : "正在同步当前代理节点与端口规则...", BusyOperationKind.SyncNode);
            AppendLog($"========== [{DateTime.Now:HH:mm:ss}] 立即同步代理节点规则 ==========");

            try
            {
                string v2Root = (V2rayNPathBox.Text ?? "").Trim();
                await Task.Run(() => PayloadAndRunnerService.ExtractEmbeddedPayload(DefaultInstallRoot, AppendLog));
                string applyScript = GetScriptPath("14-apply-policy.ps1");
                var args = new List<string> { "-Root", DefaultInstallRoot, "-SyncNodeOnly" };
                if (!string.IsNullOrWhiteSpace(v2Root))
                {
                    args.Add("-V2rayNRoot");
                    args.Add(v2Root);
                }

                int code = await PayloadAndRunnerService.RunPowerShellScriptAsync(applyScript, args, AppendLog);
                await RefreshDashboardAsync(reloadPolicy: false);
                string elapsed = FormatElapsedClock(_busyStopwatch?.Elapsed ?? TimeSpan.Zero);
                CompleteBusyTask(code == 0 ? StatusTone.Success : StatusTone.Warning,
                    code == 0
                        ? (LocalizationService.IsEnglish ? "Active node rule synchronized" : "当前节点规则同步完成")
                        : (LocalizationService.IsEnglish ? $"Node sync finished (exit={code})" : $"节点同步结束 (exit={code})"));
                AppendLog($"========== 节点同步完成 (exit={code}, 耗时 {elapsed}) ==========");
                await DismissBusyProgressAsync(afterModal: false);
            }
            catch (Exception ex)
            {
                CompleteBusyTask(StatusTone.Danger, LocalizationService.IsEnglish ? "Node sync error" : "节点同步发生异常");
                AppendLog("[异常] " + ex.Message);
                await DismissBusyProgressAsync(afterModal: false);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async void SyncCandidatesBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_isBusy) return;
            if (!EnsureAdminOrPromptElevate()) return;

            ExpandConsole();
            string busyMsg = LocalizationService.IsEnglish
                ? "Scanning v2rayN profiles and refreshing candidate node whitelist..."
                : "正在扫描 v2rayN 节点库并刷新候选白名单...";
            SetBusy(true, busyMsg, BusyOperationKind.SyncCandidates);
            AppendLog($"========== [{DateTime.Now:HH:mm:ss}] 刷新候选节点白名单 ==========");

            try
            {
                string v2Root = (V2rayNPathBox.Text ?? "").Trim();
                await Task.Run(() => PayloadAndRunnerService.ExtractEmbeddedPayload(DefaultInstallRoot, AppendLog));
                string applyScript = GetScriptPath("14-apply-policy.ps1");
                var args = new List<string> { "-Root", DefaultInstallRoot, "-SyncCandidateNodes" };
                if (!string.IsNullOrWhiteSpace(v2Root))
                {
                    args.Add("-V2rayNRoot");
                    args.Add(v2Root);
                }

                int code = await PayloadAndRunnerService.RunPowerShellScriptAsync(applyScript, args, AppendLog);
                await RefreshDashboardAsync(reloadPolicy: false);
                string elapsed = FormatElapsedClock(_busyStopwatch?.Elapsed ?? TimeSpan.Zero);
                CompleteBusyTask(code == 0 ? StatusTone.Success : StatusTone.Warning,
                    code == 0
                        ? (LocalizationService.IsEnglish ? "Candidate node whitelist refreshed" : "候选节点白名单刷新完成")
                        : (LocalizationService.IsEnglish ? $"Candidate refresh exited ({code})" : $"候选节点刷新结束 (exit={code})"));
                AppendLog($"========== 候选节点白名单刷新完成 (exit={code}, 耗时 {elapsed}) ==========");
                await DismissBusyProgressAsync(afterModal: false);
            }
            catch (Exception ex)
            {
                CompleteBusyTask(StatusTone.Danger, LocalizationService.IsEnglish ? "Candidate refresh error" : "候选节点刷新异常");
                AppendLog("[异常] " + ex.Message);
                await DismissBusyProgressAsync(afterModal: false);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async void ClearSysProxyBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_isBusy) return;
            if (!EnsureAdminOrPromptElevate()) return;

            ExpandConsole();
            bool enableAction = !_snapshot.SystemProxyEnabled;
            string busyMsg = enableAction
                ? (LocalizationService.IsEnglish ? "Configuring Windows auto system proxy and refreshing WinINET..." : "正在自动配置 Windows 系统代理并刷新 WinINET...")
                : (LocalizationService.IsEnglish ? "Disabling Windows system proxy and refreshing WinINET..." : "正在关闭系统代理并刷新 WinINET...");
            SetBusy(true, busyMsg, BusyOperationKind.ToggleSysProxy);
            try
            {
                string v2Root = (V2rayNPathBox.Text ?? "").Trim();
                await Task.Run(() => PayloadAndRunnerService.ExtractEmbeddedPayload(DefaultInstallRoot, AppendLog));
                string applyScript = GetScriptPath("14-apply-policy.ps1");
                var args = new List<string> { "-Root", DefaultInstallRoot };
                if (enableAction)
                {
                    args.Add("-SetSystemProxy");
                }
                else
                {
                    args.Add("-ClearSystemProxy");
                }
                if (!string.IsNullOrWhiteSpace(v2Root))
                {
                    args.Add("-V2rayNRoot");
                    args.Add(v2Root);
                }
                int code = await PayloadAndRunnerService.RunPowerShellScriptAsync(applyScript, args, AppendLog);
                await RefreshDashboardAsync(reloadPolicy: true);
                bool en = LocalizationService.IsEnglish;
                if (code == 0)
                {
                    CompleteBusyTask(StatusTone.Success,
                        enableAction
                            ? (en ? "Auto system proxy verified ON" : "Windows 自动系统代理已开启并回读验证")
                            : (en ? "System proxy verified OFF" : "Windows 系统代理已关闭并回读验证"));

                    bool v2rayRunning = Process.GetProcessesByName("v2rayN").Length > 0;
                    if (v2rayRunning)
                    {
                        string targetSettingName = enableAction
                            ? (en ? "Set system proxy" : "自动配置系统代理")
                            : (en ? "Clear system proxy" : "清除系统代理");
                        string warnTitle = LocalizationService.T("V2rayNNoticeTitle");
                        string warnMsg = LocalizationService.T("V2rayNNoticeMsg", targetSettingName);
                        AppendLog("[i] " + warnMsg.Replace("\n\n", " "));
                        await ShowNativeAlertAsync(warnTitle, warnMsg, okText: en ? "Got it" : "我知道了", isSuccess: false);
                        await DismissBusyProgressAsync(afterModal: true);
                    }
                    else
                    {
                        await DismissBusyProgressAsync(afterModal: false);
                    }
                }
                else if (code == 7)
                {
                    CompleteBusyTask(StatusTone.Warning,
                        en ? "System proxy switched, preference not saved (exit=7)" : "系统代理已切换，但偏好未保存 (exit=7)");
                    await ShowNativeAlertAsync(
                        en ? "Partial system proxy update" : "系统代理部分更新",
                        en ? "Windows system proxy was switched and read back, but persisting AutoSystemProxy or v2rayN guiNConfig.json failed (exit=7).\n\nNext startup or policy sync may revert to the previous setting. Check the console log for details."
                           : "Windows 系统代理已切换并回读生效，但自动代理偏好（guard-policy.json）或 v2rayN 配置未能保存 (exit=7)。\n\n下次启动或同步时可能恢复旧设置，请查看控制台日志排查原因。",
                        okText: en ? "View log" : "查看日志",
                        isSuccess: false,
                        subtitle: en ? "Partial success (exit=7)" : "部分成功 (exit=7)");
                    await DismissBusyProgressAsync(afterModal: true);
                }
                else
                {
                    CompleteBusyTask(StatusTone.Danger,
                        en ? $"System proxy update failed (exit={code})" : $"系统代理切换失败 (exit={code})");
                    await ShowNativeAlertAsync(
                        en ? "System proxy update failed" : "系统代理切换失败",
                        en ? $"Writing or reading back Windows system proxy failed (exit={code}). See the console log for details."
                           : $"写入或回读 Windows 系统代理失败 (exit={code})，未确认生效。请查看下方控制台日志。",
                        okText: en ? "OK" : "我知道了",
                        isSuccess: false,
                        subtitle: en ? "Proxy update failed" : "代理操作失败");
                    await DismissBusyProgressAsync(afterModal: true);
                }
            }
            catch (Exception ex)
            {
                CompleteBusyTask(StatusTone.Danger, LocalizationService.IsEnglish ? "System proxy update failed" : "系统代理切换异常");
                AppendLog("[异常] " + ex.Message);
                await DismissBusyProgressAsync(afterModal: false);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async void RegressionBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_isBusy) return;
            if (!EnsureAdminOrPromptElevate()) return;

            ExpandConsole();
            SetBusy(true, LocalizationService.IsEnglish
                ? "Running full kernel leak-defense regression (includes 10s live capture)..."
                : "正在运行全量内核回归体检（含 10 秒实机抓包与 Fail-Closed 演练）...", BusyOperationKind.Regression);
            AppendLog($"========== [{DateTime.Now:HH:mm:ss}] 启动全量防泄漏回归体检 ==========");

            try
            {
                string v2Root = (V2rayNPathBox.Text ?? "").Trim();
                await Task.Run(() => PayloadAndRunnerService.ExtractEmbeddedPayload(DefaultInstallRoot, AppendLog));
                string regScript = GetScriptPath("12-regression.ps1");
                var args = new List<string> { "-Root", DefaultInstallRoot };
                if (!string.IsNullOrWhiteSpace(v2Root))
                {
                    args.Add("-V2rayNRoot");
                    args.Add(v2Root);
                }

                // Capture the console stream as well as printing it: 12-regression.ps1 now
                // emits grey [SKIP] lines and a SKIP=n counter. A skipped check is NOT a
                // passed check, so exit 0 (which only means FAIL=0) must not produce a
                // green "all checks passed / zero leak" banner when the core config was
                // absent (e.g. v2rayN not running) and B1 was never inspected at all.
                var regressionOutput = new System.Collections.Concurrent.ConcurrentQueue<string>();
                Action<string> onRegressionLine = line =>
                {
                    AppendLog(line);
                    if (!string.IsNullOrEmpty(line)) regressionOutput.Enqueue(line);
                };
                int code = await PayloadAndRunnerService.RunPowerShellScriptAsync(regScript, args, onRegressionLine);
                await RefreshDashboardAsync(reloadPolicy: false);

                string regOutput = string.Join("\n", regressionOutput);
                int skipped = 0;
                Match skipMatch = Regex.Match(regOutput, @"SKIP=(\d+)");
                if (skipMatch.Success) int.TryParse(skipMatch.Groups[1].Value, out skipped);
                if (skipped == 0) skipped = Regex.Matches(regOutput, @"\[SKIP\]").Count;

                bool en = LocalizationService.IsEnglish;
                if (code == 0 && skipped == 0)
                {
                    CompleteBusyTask(StatusTone.Success, en ? "Regression complete (FAIL=0)" : "全链路回归体检完成 (FAIL=0)");
                    await ShowNativeAlertAsync(
                        en ? "Regression complete" : "全链路体检完成",
                        en ? "Every executed kernel leak-defense check passed (FAIL=0).\n\nThis result does not cover non-standard STUN/TURN ports (including udp/443) or origin-scoped direct rules. See the console for the full report and caveats."
                           : "全链路内核防泄漏体检的已执行项全部通过 (FAIL=0)。\n\n本结论不覆盖非常规 STUN/TURN 端口（含 udp/443）与 origin-scoped 直连规则；完整报告与 caveat 披露见下方实时控制台。",
                        okText: en ? "Done" : "完成",
                        isSuccess: true,
                        subtitle: en ? "Regression report / FAIL=0" : "体检报告 / FAIL=0");
                }
                else if (code == 0)
                {
                    // Deliberately NOT a success tone: no failure does not mean full coverage.
                    CompleteBusyTask(StatusTone.Warning, en ? $"Completed, {skipped} check(s) skipped" : $"体检完成，{skipped} 项未执行");
                    await ShowNativeAlertAsync(
                        en ? "Completed with skipped checks" : "体检完成（存在跳过项）",
                        en ? $"No check failed (FAIL=0), but {skipped} check(s) were skipped and were NOT verified.\n\nA skipped check is not a passed check. Open the console for the [SKIP] lines; if B1 was skipped, start v2rayN and run the regression again."
                           : $"本次体检没有失败项 (FAIL=0)，但有 {skipped} 项检查未执行（未获验证）。\n\n跳过不等于通过。请在下方控制台查看 [SKIP] 行；若 B1 被跳过，请先启动 v2rayN 再重跑体检。",
                        okText: en ? "View console" : "查看控制台",
                        isSuccess: false,
                        subtitle: en ? "Incomplete verification" : "验证不完整");
                }
                else
                {
                    CompleteBusyTask(StatusTone.Danger, en ? $"Checks failed (exit={code})" : $"体检检测到未通过项 (exit={code})");
                    await ShowNativeAlertAsync(
                        en ? "Regression report" : "健康体检报告",
                        en ? $"The regression found failing checks (exit={code}).\n\nSee the console below for the failed items and their remediation hints."
                           : $"全链路体检检测到未通过项 (exit={code})。\n\n请在下方实时控制台中查看具体的未通过项目与诊断建议。",
                        okText: en ? "View log" : "查看日志",
                        isSuccess: false,
                        subtitle: en ? "Regression report" : "健康体检报告");
                }
                await DismissBusyProgressAsync(afterModal: true);
            }
            catch (Exception ex)
            {
                CompleteBusyTask(StatusTone.Danger, LocalizationService.IsEnglish ? "Regression error" : "体检执行异常");
                AppendLog("[异常] " + ex.Message);
                await ShowNativeAlertAsync("体检执行异常", ex.Message, okText: "关闭", isSuccess: false, subtitle: "执行异常");
                await DismissBusyProgressAsync(afterModal: true);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async void LeakCheckBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_isBusy) return;

            ExpandConsole();
            SetBusy(true, LocalizationService.IsEnglish
                ? "Running quick leak-shield & connectivity check..."
                : "正在执行极速防泄漏与连通性检测...", BusyOperationKind.LeakCheck);
            AppendLog($"========== [{DateTime.Now:HH:mm:ss}] 启动极速防泄漏与连通性自测 ==========");

            try
            {
                await Task.Run(() => PayloadAndRunnerService.ExtractEmbeddedPayload(DefaultInstallRoot, AppendLog));
                string leakScript = GetScriptPath("verify-leak-test.ps1");
                var args = new List<string>();

                int code = await PayloadAndRunnerService.RunPowerShellScriptAsync(leakScript, args, AppendLog);
                await RefreshDashboardAsync(reloadPolicy: false);

                if (code == 0)
                {
                    CompleteBusyTask(StatusTone.Success, LocalizationService.IsEnglish ? "Quick leak check PASS" : "极速防泄漏与连通性自测通过");
                    await ShowNativeAlertAsync(
                        "极速自测通过",
                        "极速健康检测全部通过：\n\n• 未检测到越权出站放行规则\n• 活跃 TUN 虚拟网卡正常在线\n• 底层物理网卡 Socket 强绑定直接出站已被内核拦截 (Fail-Closed)\n• 国内外与 AI 核心服务通道通信正常",
                        okText: "好",
                        isSuccess: true,
                        subtitle: "极速自检通过");
                }
                else if (code == 2)
                {
                    CompleteBusyTask(StatusTone.Warning, LocalizationService.IsEnglish ? "Quick check INCONCLUSIVE (exit=2)" : "极速自测结果未确认 (exit=2)");
                    await ShowNativeAlertAsync(
                        LocalizationService.IsEnglish ? "Quick check inconclusive" : "极速自测未确认 (INCONCLUSIVE)",
                        LocalizationService.IsEnglish
                            ? "No leak or hard failure was detected, but decisive STUN/TUN preconditions were not met (exit=2).\n\nStart v2rayN with TUN enabled and re-run to complete verification."
                            : "未发现泄漏或硬性失败，但关键判定前置条件未满足（例如 TUN 未开启或未定位到核心配置，exit=2）。\n\n请启动 v2rayN 并开启 TUN 后重试以完成验证。",
                        okText: LocalizationService.IsEnglish ? "View log" : "查看日志",
                        isSuccess: false,
                        subtitle: LocalizationService.IsEnglish ? "Inconclusive (exit=2)" : "未验证 / 不可判定");
                }
                else if (code == 3)
                {
                    CompleteBusyTask(StatusTone.Warning, LocalizationService.IsEnglish ? "Leak check OK, connectivity degraded (3)" : "防泄漏通过，但连通性探测异常 (3)");
                    await ShowNativeAlertAsync(
                        "防泄漏通过，但连通性异常",
                        "底层防泄漏拦截已生效，但部分国内外 / AI 服务连通性探测超时或失败（exit=3）。\n\n请检查代理节点状态、v2rayN 运行状态或当前物理网络后重试。",
                        okText: "知道了",
                        isSuccess: false,
                        subtitle: "连通性探测异常");
                }
                else
                {
                    CompleteBusyTask(StatusTone.Danger, LocalizationService.IsEnglish ? $"Quick check FAILED (exit={code})" : $"极速自测发现硬失败 (exit={code})");
                    await ShowNativeAlertAsync(
                        "极速自测失败",
                        $"极速自测发现规则缺失、越权规则或 STUN 响应失败 (exit={code})。\n\n请在下方实时控制台中查看检测细节并修复。",
                        okText: "查看日志",
                        isSuccess: false,
                        subtitle: "极速自测告警");
                }
                await DismissBusyProgressAsync(afterModal: true);
            }
            catch (Exception ex)
            {
                CompleteBusyTask(StatusTone.Danger, LocalizationService.IsEnglish ? "Quick check failed" : "极速自测执行异常");
                AppendLog($"[ERROR] 极速自测执行异常: {ex.Message}");
                await ShowNativeAlertAsync("极速自测异常", ex.Message, okText: "关闭", isSuccess: false, subtitle: "执行异常");
                await DismissBusyProgressAsync(afterModal: true);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async void UninstallBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_isBusy) return;
            if (!EnsureAdminOrPromptElevate()) return;

            if (_snapshot == null || (!_snapshot.IsDeployed && !_snapshot.BaselineExists))
            {
                await ShowNativeAlertAsync(
                    "系统已处于初始状态",
                    "当前系统未激活任何 AI-Net-Guard 防护规则与计划任务，网络已处于 Windows 初始状态，无需重复卸载。\n\n如需开启零泄漏安全防护，请勾选所需功能后点击右侧【首次一键部署防护】。",
                    okText: "我知道了",
                    isSuccess: true,
                    subtitle: "系统初始状态");
                return;
            }

            bool confirm = await ShowNativeConfirmAsync(
                "确认一键卸载 AI-Net-Guard",
                "此操作将执行底层安全回滚 (09-rollback.ps1)：\n\n" +
                "• 移除所有 AI-Guard-* 防火墙与底层计划任务\n" +
                "• 导入备份，恢复 Windows 原始防火墙出站放行策略 (所有备份规则完整恢复)\n" +
                "• 恢复原始 DHCP / DNS、IPv6 绑定（按网卡 GUID 匹配）、前缀优先级与 NTP 时间服务\n" +
                "• 按写入前快照恢复系统代理与目录访问权限\n\n" +
                "卸载后所有 17 项策略开关将全部关闭，界面状态将同步刷新。",
                okText: "确认卸载并恢复",
                cancelText: "取消",
                isDestructive: true,
                subtitle: "系统回滚恢复确认",
                icon: "🗑️");

            if (!confirm) return;

            ExpandConsole();
            SetBusy(true, LocalizationService.IsEnglish ? "Rolling back firewall, DNS, IPv6, tasks & ACL..." : "正在回滚防火墙、DNS、IPv6、计划任务与目录权限...", BusyOperationKind.Uninstall);
            AppendLog($"========== [{DateTime.Now:HH:mm:ss}] 开始一键卸载恢复 (09-rollback.ps1) ==========");

            try
            {
                await Task.Run(() => PayloadAndRunnerService.ExtractEmbeddedPayload(DefaultInstallRoot, AppendLog));
                string rbScript = GetScriptPath("09-rollback.ps1");
                var pendingUninstallItems = new System.Collections.Concurrent.ConcurrentQueue<string>();
                Action<string> onRbLine = line =>
                {
                    AppendLog(line);
                    if (!string.IsNullOrEmpty(line))
                    {
                        int pIdx = line.IndexOf("PENDING_ACTION:", StringComparison.OrdinalIgnoreCase);
                        if (pIdx >= 0)
                        {
                            string item = line.Substring(pIdx + "PENDING_ACTION:".Length).Trim();
                            if (!string.IsNullOrEmpty(item)) pendingUninstallItems.Enqueue(item);
                        }
                    }
                };
                int code = await PayloadAndRunnerService.RunPowerShellScriptAsync(
                    rbScript,
                    new[] { "-Root", DefaultInstallRoot },
                    onRbLine);

                await RefreshDashboardAsync(reloadPolicy: true);
                if (code == 0)
                {
                    var pendingList = pendingUninstallItems.ToList();
                    if (pendingList.Count > 0)
                    {
                        CompleteBusyTask(StatusTone.Warning, LocalizationService.IsEnglish ? $"Rollback complete ({pendingList.Count} pending item(s))" : $"Windows 防护已卸载（{pendingList.Count} 项待确认）");
                        AppendLog($"========== [{DateTime.Now:HH:mm:ss}] 已还原 Windows 防护状态（含 {pendingList.Count} 项待确认项） ==========");
                        string bullets = string.Join("\n• ", pendingList);
                        await ShowNativeAlertAsync(
                            LocalizationService.IsEnglish ? "Uninstall complete (pending items)" : "卸载完成（有待确认外部项）",
                            (LocalizationService.IsEnglish
                                ? "Windows firewall, DNS, IPv6, and scheduled tasks have been restored. Please review the following external/disconnected item(s):\n\n• "
                                : "Windows 防护与系统网络设置已按基线还原，但存在以下待确认项：\n\n• ") + bullets,
                            okText: LocalizationService.IsEnglish ? "Got it" : "我知道了",
                            isSuccess: false,
                            subtitle: LocalizationService.IsEnglish ? "Restored with pending items" : "存在待确认外部项");
                    }
                    else
                    {
                        CompleteBusyTask(StatusTone.Success, LocalizationService.IsEnglish ? "Rollback complete" : "已完整卸载并恢复系统初始状态");
                        AppendLog($"========== [{DateTime.Now:HH:mm:ss}] 已成功恢复系统初始状态 ==========");
                        await ShowNativeAlertAsync(
                            "卸载恢复完成",
                            "已完整卸载 AI-Net-Guard 防护，所有防护功能已停用，系统已恢复初始网络与防火墙设置。",
                            okText: "完成",
                            isSuccess: true,
                            subtitle: "系统初始状态已还原");
                    }
                }
                else
                {
                    CompleteBusyTask(StatusTone.Warning, LocalizationService.IsEnglish ? $"Rollback exited ({code})" : $"回滚结束 (exit={code})");
                    await ShowNativeAlertAsync(
                        "回滚过程提示",
                        $"回滚脚本返回非零退出码 (exit={code})，请查看控制台日志了解具体执行细节。",
                        okText: "我知道了",
                        isSuccess: false,
                        subtitle: "回滚状态提示");
                }
                await DismissBusyProgressAsync(afterModal: true);
            }
            catch (Exception ex)
            {
                CompleteBusyTask(StatusTone.Danger, LocalizationService.IsEnglish ? "Rollback error" : "卸载回滚异常");
                AppendLog($"[ERROR] 卸载异常: {ex.Message}");
                await ShowNativeAlertAsync("卸载回滚异常", ex.Message, okText: "关闭", isSuccess: false, subtitle: "执行异常");
                await DismissBusyProgressAsync(afterModal: true);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async void RescueBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_isBusy) return;
            if (!EnsureAdminOrPromptElevate()) return;

            bool en = LocalizationService.IsEnglish;
            bool confirm = await ShowNativeConfirmAsync(
                LocalizationService.T("RescueConfirmTitle"),
                LocalizationService.T("RescueConfirmMsg"),
                okText: en ? "Run Quick Rescue" : "立即快速恢复联网",
                cancelText: LocalizationService.T("Cancel"),
                isDestructive: true,
                subtitle: en ? "Quick Connectivity Rescue" : "快速恢复联网（保留入站策略与备份）",
                icon: "🛟");

            if (!confirm) return;

            ExpandConsole();
            SetBusy(true, en ? "Running Quick Connectivity Rescue..." : "正在执行快速恢复联网（保留入站策略与原始备份）...", BusyOperationKind.Rescue);
            AppendLog($"========== [{DateTime.Now:HH:mm:ss}] 启动快速恢复联网 (Emergency Rescue - Mode=Quick) ==========");

            try
            {
                await Task.Run(() => PayloadAndRunnerService.ExtractEmbeddedPayload(DefaultInstallRoot, AppendLog));

                string rescuePs = GetScriptPath("19-emergency-rescue.ps1");
                int exitCode;
                if (File.Exists(rescuePs))
                {
                    exitCode = await PayloadAndRunnerService.RunPowerShellScriptAsync(
                        rescuePs,
                        new[] { "-Mode", "Quick", "-Root", DefaultInstallRoot, "-NonInteractive" },
                        AppendLog);
                }
                else
                {
                    string rescueBat = Path.Combine(DefaultInstallRoot, "Emergency-Rescue.bat");
                    if (!File.Exists(rescueBat))
                    {
                        string localBat = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Emergency-Rescue.bat");
                        if (File.Exists(localBat)) rescueBat = localBat;
                    }
                    if (File.Exists(rescueBat))
                    {
                        exitCode = await Task.Run(() =>
                        {
                            var psi = new ProcessStartInfo
                            {
                                FileName = "cmd.exe",
                                Arguments = $"/c \"call \"{rescueBat}\" --mode quick --non-interactive --root \"{DefaultInstallRoot}\"\"",
                                UseShellExecute = false,
                                CreateNoWindow = true,
                                RedirectStandardOutput = true,
                                RedirectStandardError = true,
                                StandardOutputEncoding = System.Text.Encoding.UTF8,
                                StandardErrorEncoding = System.Text.Encoding.UTF8
                            };
                            using (var proc = Process.Start(psi))
                            {
                                proc.OutputDataReceived += (s, ev) => { if (ev.Data != null) AppendLog(ev.Data); };
                                proc.ErrorDataReceived += (s, ev) => { if (ev.Data != null) AppendLog(ev.Data); };
                                proc.BeginOutputReadLine();
                                proc.BeginErrorReadLine();
                                proc.WaitForExit();
                                return proc.ExitCode;
                            }
                        });
                    }
                    else
                    {
                        AppendLog("[WARN] 未找到 19-emergency-rescue.ps1 或 Emergency-Rescue.bat，执行内置安全脱困（仅放行出站，不修改入站策略）...");
                        exitCode = await Task.Run(() =>
                        {
                            var psi = new ProcessStartInfo
                            {
                                FileName = "powershell.exe",
                                Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"$ErrorActionPreference='Stop'; Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Allow; Get-NetFirewallRule -DisplayName '*AI-Guard*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop; ipconfig /flushdns | Out-Null\"",
                                CreateNoWindow = true,
                                UseShellExecute = false
                            };
                            using (var proc = Process.Start(psi))
                            {
                                proc.WaitForExit();
                                return proc.ExitCode == 0 ? 10 : 1;
                            }
                        });
                    }
                }

                if (exitCode == 0 || exitCode == 10)
                {
                    _draftPolicy?.DisableAll();
                }
                await RefreshDashboardAsync(reloadPolicy: true);
                AppendLog($"========== [{DateTime.Now:HH:mm:ss}] 应急恢复结束 (exit={exitCode}) ==========");

                if (exitCode == 0)
                {
                    CompleteBusyTask(StatusTone.Success, en ? "Quick rescue verified (exit=0)" : "快速恢复完成并已验证连通性");
                    await ShowNativeAlertAsync(
                        en ? "Quick rescue completed" : "快速恢复联网已完成",
                        en ? "AI-Net-Guard outbound blocks were removed, existing firewall inbound policy and original backups were preserved, and external connectivity was verified."
                           : "AI-Net-Guard 出站拦截已解除，原有防火墙入站策略与 backup 原始备份均已保留，且已验证 DNS 与外部网络连通性。",
                        okText: en ? "Done" : "我知道了",
                        isSuccess: true,
                        subtitle: en ? "Verified recovery (exit=0)" : "恢复已验证");
                }
                else if (exitCode == 10)
                {
                    CompleteBusyTask(StatusTone.Warning, en ? "Local recovery OK; connectivity unconfirmed (10)" : "本地已恢复，外网连通性未确认 (exit=10)");
                    await ShowNativeAlertAsync(
                        en ? "Local recovery verified (connectivity unconfirmed)" : "本地恢复已完成（外网连通性未确认）",
                        en ? "Local AI-Net-Guard blocks were cleared and original inbound policy & backups were preserved, but external endpoints did not answer.\n\nThis usually indicates a physical Wi-Fi/router/ISP issue rather than a local guard block."
                           : "本地 AI-Net-Guard 防火墙与代理阻断已确认解除，原入站策略与原始备份已保留；但外部连通性探针未收到响应。\n\n请检查物理网络、路由器或宽带连接状态（无需重复重置本地防火墙）。",
                        okText: en ? "Got it" : "我知道了",
                        isSuccess: false,
                        subtitle: en ? "External status unconfirmed (exit=10)" : "外网状态未确认");
                }
                else if (exitCode == 2)
                {
                    CompleteBusyTask(StatusTone.Warning, en ? "Partial recovery (exit=2)" : "部分恢复：存在失败步骤 (exit=2)");
                    await ShowNativeAlertAsync(
                        en ? "Partial recovery" : "部分恢复（请查看失败步骤）",
                        en ? "One or more required rescue steps failed (exit=2). Original backups under C:\\AI-Net-Guard\\backup were preserved so you can inspect the console log and retry."
                           : "部分必要恢复步骤未能成功 (exit=2)。系统已完整保留 C:\\AI-Net-Guard\\backup 下的原始备份与恢复元数据，请查看控制台日志中的失败项并重试。",
                        okText: en ? "View log" : "查看日志",
                        isSuccess: false,
                        subtitle: en ? "Partial recovery (exit=2)" : "部分恢复");
                }
                else
                {
                    CompleteBusyTask(StatusTone.Danger, en ? $"Rescue failed (exit={exitCode})" : $"恢复失败 (exit={exitCode})");
                    await ShowNativeAlertAsync(
                        en ? "Rescue failed" : "应急恢复失败",
                        en ? $"Emergency rescue failed (exit={exitCode}). Original backups under C:\\AI-Net-Guard\\backup were preserved. Review the console log before retrying."
                           : $"应急恢复未能完成 (exit={exitCode})。原始备份与元数据已保留在 C:\\AI-Net-Guard\\backup，请查看下方控制台日志。",
                        okText: en ? "View log" : "查看日志",
                        isSuccess: false,
                        subtitle: en ? "Recovery failed" : "恢复失败");
                }
                await DismissBusyProgressAsync(afterModal: true);
            }
            catch (Exception ex)
            {
                CompleteBusyTask(StatusTone.Danger, en ? "Emergency rescue error" : "脱困执行异常");
                AppendLog("[异常] " + ex.Message);
                await ShowNativeAlertAsync(en ? "Rescue error" : "脱困执行异常", ex.Message, okText: en ? "Close" : "确定", isSuccess: false, subtitle: en ? "Runtime error" : "执行异常");
                await DismissBusyProgressAsync(afterModal: true);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private void RefreshBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_isBusy) return;
            RefreshDashboard(reloadPolicy: false);
            SetFooterStatusPill(
                LocalizationService.IsEnglish ? $"Refreshed {DateTime.Now:HH:mm:ss}" : $"已刷新 {DateTime.Now:HH:mm:ss}",
                LocalizationService.IsEnglish ? $"Refreshed system telemetry at {DateTime.Now:HH:mm:ss}" : $"已于 {DateTime.Now:HH:mm:ss} 刷新系统实时状态",
                StatusTone.Neutral);
        }

        private void OpenDirBtn_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                string dir = Directory.Exists(DefaultInstallRoot) ? DefaultInstallRoot : AppDomain.CurrentDomain.BaseDirectory;
                Process.Start(new ProcessStartInfo
                {
                    FileName = "explorer.exe",
                    Arguments = "\"" + dir + "\"",
                    UseShellExecute = true
                });
            }
            catch { }
        }

        private void ToggleConsoleBtn_Click(object sender, RoutedEventArgs e)
        {
            if (ConsoleBodyBorder.Visibility == Visibility.Visible)
            {
                ConsoleBodyBorder.Visibility = Visibility.Collapsed;
                ToggleConsoleBtn.Content = "▶ 实时执行输出控制台（点击展开）";
            }
            else
            {
                ExpandConsole();
            }
        }

        private void CopyLogBtn_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (!string.IsNullOrEmpty(LogTextBox.Text))
                {
                    Clipboard.SetText(LogTextBox.Text);
                    SetFooterStatusPill(
                        LocalizationService.IsEnglish ? "Copied" : "日志已复制",
                        LocalizationService.IsEnglish ? "Console logs copied to clipboard" : "控制台日志已复制到剪贴板",
                        StatusTone.Neutral);
                }
            }
            catch { }
        }

        private void ClearLogBtn_Click(object sender, RoutedEventArgs e)
        {
            LogTextBox.Clear();
        }

        private async Task RunAutomatedSmokeTestAsync(string outDir)
        {
            try
            {
                Directory.CreateDirectory(outDir);
                var report = new List<string>();

                // 1. Assert all 17 feature toggles rendered
                if (_toggleBoxes.Count != 17)
                    throw new InvalidOperationException($"Expected 17 toggle switches, got {_toggleBoxes.Count}");
                report.Add($"[PASS] 17 feature toggle controls instantiated across 4 categories");

                // 2. Assert embedded payload presence
                bool hasPayload = PayloadAndRunnerService.HasEmbeddedPayload();
                if (!hasPayload)
                    throw new InvalidOperationException("Embedded payload resource AiNetGuard.Payload.zip is missing");
                report.Add("[PASS] Embedded payload AiNetGuard.Payload.zip verified inside executable");

                // 3. Exercise preset transitions & JSON roundtrip
                ApplyPresetInteractive("StrictLock");
                if (_draftPolicy.AllowCnDirect || _draftPolicy.AllowNcsi || _draftPolicy.ComputePresetKey() != "StrictLock")
                    throw new InvalidOperationException("StrictLock preset state mismatch");
                report.Add("[PASS] StrictLock preset transition verified");

                ApplyPresetInteractive("Compatible");
                if (_draftPolicy.DisablePhysicalIpv6 || _draftPolicy.DisableLlmnrNetbios || _draftPolicy.ComputePresetKey() != "Compatible")
                    throw new InvalidOperationException("Compatible preset state mismatch");
                report.Add("[PASS] Compatible preset transition verified");

                ApplyPresetInteractive("Recommended");
                if (!_draftPolicy.AllowCnDirect || !_draftPolicy.DisablePhysicalIpv6 || _draftPolicy.StrictNrptDoh || _draftPolicy.ComputePresetKey() != "Recommended")
                    throw new InvalidOperationException("Recommended preset state mismatch");
                report.Add("[PASS] Recommended preset transition verified");

                string tempJson = Path.Combine(outDir, "test-guard-policy.json");
                _draftPolicy.SaveToFile(tempJson);
                GuardPolicy reloaded = GuardPolicy.LoadFromFileOrNull(tempJson);
                if (reloaded == null || _draftPolicy.CountDifferences(reloaded) != 0)
                    throw new InvalidOperationException("GuardPolicy JSON round-trip mismatch");
                report.Add("[PASS] GuardPolicy UTF-8 JSON round-trip verified (0 diffs)");

                // Sanitize path box for clean preview screenshot
                _suppressUiEvents = true;
                V2rayNPathBox.Text = @"C:\v2rayN-windows-64";
                UpdateV2rayNValidationBadge(V2rayNPathBox.Text);
                _suppressUiEvents = false;

                await Task.Delay(180);
                UpdateLayout();

                // 4. Capture visual PNG screenshot of rendered WPF client content
                if (Content is FrameworkElement rootVisual && rootVisual.ActualWidth > 100 && rootVisual.ActualHeight > 100)
                {
                    int pxW = (int)Math.Ceiling(rootVisual.ActualWidth * 1.25);
                    int pxH = (int)Math.Ceiling(rootVisual.ActualHeight * 1.25);
                    var rtb = new RenderTargetBitmap(pxW, pxH, 120, 120, PixelFormats.Pbgra32);
                    rtb.Render(rootVisual);

                    var encoder = new PngBitmapEncoder();
                    encoder.Frames.Add(BitmapFrame.Create(rtb));
                    string pngPath = Path.Combine(outDir, "gui-preview.png");
                    using (var fs = new FileStream(pngPath, FileMode.Create, FileAccess.Write))
                    {
                        encoder.Save(fs);
                    }
                    report.Add($"[PASS] Rendered high-DPI WPF screenshot: {pngPath} ({pxW}x{pxH})");
                }

                // 4a. Verify exit=0 partial-apply warning resolution and warning/danger hold timing at runtime
                bool incomplete = false;
                bool pendingReadFailed = false;
                InspectApplyOutputLine("routine apply line", ref incomplete, ref pendingReadFailed);
                ApplyExitZeroOutcome cleanOutcome = ResolveApplyExitZeroOutcome(incomplete, pendingReadFailed, true, "00:00");
                if (incomplete || pendingReadFailed || cleanOutcome.Tone != StatusTone.Success ||
                    string.IsNullOrEmpty(cleanOutcome.BannerLabel) || string.IsNullOrEmpty(cleanOutcome.LogSummary))
                    throw new InvalidOperationException("Clean exit=0 apply outcome did not resolve to Success");

                incomplete = false;
                pendingReadFailed = false;
                InspectApplyOutputLine("    SKIPPED DNS write on \"Ethernet\": original DNS backup is incomplete", ref incomplete, ref pendingReadFailed);
                ApplyExitZeroOutcome dnsSkipOutcome = ResolveApplyExitZeroOutcome(incomplete, pendingReadFailed, true, "00:00");
                if (!incomplete || pendingReadFailed || dnsSkipOutcome.Tone != StatusTone.Warning)
                    throw new InvalidOperationException("SKIPPED DNS write on exit=0 apply outcome did not resolve to Warning");

                incomplete = false;
                pendingReadFailed = false;
                InspectApplyOutputLine("    SKIPPED Strict DoH DNS write on \"Ethernet\": original DNS backup is incomplete", ref incomplete, ref pendingReadFailed);
                ApplyExitZeroOutcome strictSkipOutcome = ResolveApplyExitZeroOutcome(incomplete, pendingReadFailed, true, "00:00");
                if (!incomplete || pendingReadFailed || strictSkipOutcome.Tone != StatusTone.Warning)
                    throw new InvalidOperationException("SKIPPED Strict DoH DNS write on exit=0 apply outcome did not resolve to Warning");

                incomplete = false;
                pendingReadFailed = false;
                InspectApplyOutputLine("PARTIAL_NOTICE: pending_restore_read_failed - corrupt pending-adapter-restore.json", ref incomplete, ref pendingReadFailed);
                ApplyExitZeroOutcome pendingFailOutcome = ResolveApplyExitZeroOutcome(incomplete, pendingReadFailed, true, "00:00");
                if (incomplete || !pendingReadFailed || pendingFailOutcome.Tone != StatusTone.Warning)
                    throw new InvalidOperationException("pending_restore_read_failed exit=0 apply outcome did not resolve to Warning");

                incomplete = false;
                pendingReadFailed = false;
                InspectApplyOutputLine("    SKIPPED DNS write on \"Ethernet\": original DNS backup is incomplete", ref incomplete, ref pendingReadFailed);
                InspectApplyOutputLine("PARTIAL_NOTICE: pending_restore_read_failed - corrupt pending-adapter-restore.json", ref incomplete, ref pendingReadFailed);
                if (!incomplete || !pendingReadFailed)
                    throw new InvalidOperationException("Combined partial-apply output did not set both warning flags");
                ApplyExitZeroOutcome bothEn = ResolveApplyExitZeroOutcome(incomplete, pendingReadFailed, true, "12:34");
                ApplyExitZeroOutcome bothZh = ResolveApplyExitZeroOutcome(incomplete, pendingReadFailed, false, "12:34");
                if (bothEn.Tone != StatusTone.Warning || bothZh.Tone != StatusTone.Warning ||
                    !bothEn.BannerLabel.Contains("DNS") || !bothEn.BannerLabel.Contains("backup") ||
                    !bothEn.BannerLabel.Contains("pending-adapter-restore.json") ||
                    !bothZh.BannerLabel.Contains("DNS") || !bothZh.BannerLabel.Contains("备份") ||
                    !bothZh.BannerLabel.Contains("pending-adapter-restore.json"))
                    throw new InvalidOperationException("Combined partial-apply warning labels must mention both DNS backup and pending-adapter-restore.json in EN and ZH");

                if (GetBusyDismissHoldMs(false, StatusTone.Warning, false) < 2500 ||
                    GetBusyDismissHoldMs(false, StatusTone.Warning, false) != 3200 ||
                    GetBusyDismissHoldMs(false, StatusTone.Danger, false) < 2500 ||
                    GetBusyDismissHoldMs(false, StatusTone.Danger, false) != 3200 ||
                    GetBusyDismissHoldMs(false, StatusTone.Success, false) != 750 ||
                    GetBusyDismissHoldMs(true, StatusTone.Warning, false) != 380 ||
                    GetBusyDismissHoldMs(false, StatusTone.Warning, true) != 40)
                    throw new InvalidOperationException("GetBusyDismissHoldMs warning/danger hold timing mismatch");
                report.Add("[PASS] Partial-apply warning resolution and warning hold timing verified at runtime");

                // 4b. Verify execution progress bar lifecycle (start -> milestone -> freeze on CompleteBusyTask -> collapse)
                SetBusy(true, "正在运行全量内核回归体检（含 10 秒实机抓包与 Fail-Closed 演练）...", BusyOperationKind.Regression);
                UpdateBusyProgressFromLog("--- 5. DNS capture (10 s, dynamic NIC IPs) ---");
                if (BusyProgressPanel.Visibility != Visibility.Visible || _busyProgressPercent != 70 || BusyProgressBar.IsIndeterminate)
                    throw new InvalidOperationException("BusyProgressPanel milestone transition failed");
                await Task.Delay(260);
                UpdateLayout();

                if (Content is FrameworkElement busyVisual && busyVisual.ActualWidth > 100 && busyVisual.ActualHeight > 100)
                {
                    int bW = (int)Math.Ceiling(busyVisual.ActualWidth * 1.25);
                    int bH = (int)Math.Ceiling(busyVisual.ActualHeight * 1.25);
                    var bRtb = new RenderTargetBitmap(bW, bH, 120, 120, PixelFormats.Pbgra32);
                    bRtb.Render(busyVisual);
                    var bEnc = new PngBitmapEncoder();
                    bEnc.Frames.Add(BitmapFrame.Create(bRtb));
                    string busyPngPath = Path.Combine(outDir, "gui-preview-busy.png");
                    using (var bfs = new FileStream(busyPngPath, FileMode.Create, FileAccess.Write))
                    {
                        bEnc.Save(bfs);
                    }
                }

                CompleteBusyTask(StatusTone.Success, "全链路回归体检完成 (FAIL=0)");
                if (!_busyFinished || (_busyElapsedTimer != null && _busyElapsedTimer.IsEnabled) || _busyProgressPercent != 100 || BusyProgressBar.IsIndeterminate)
                    throw new InvalidOperationException("CompleteBusyTask failed to freeze timer and snap progress to 100%");
                CompleteBusyTask(StatusTone.Warning, "Warning tone verification");
                if (_busyCompletedTone != StatusTone.Warning || BusyProgressBar.Foreground != (Brush)FindResource("WarnBrush"))
                    throw new InvalidOperationException("CompleteBusyTask failed to apply Warning tone and WarnBrush to BusyProgressBar");
                await DismissBusyProgressAsync(afterModal: true);
                SetBusy(false);
                if (BusyProgressPanel.Visibility != Visibility.Collapsed)
                    throw new InvalidOperationException("SetBusy(false) failed to collapse BusyProgressPanel");
                report.Add("[PASS] Execution progress strip lifecycle verified (milestone -> freeze on complete -> smooth dismiss -> collapse)");

                // 5. Test embedded payload extraction into isolated sandbox folder
                string sandboxExtractDir = Path.Combine(outDir, "extracted-payload");
                int extracted = PayloadAndRunnerService.ExtractEmbeddedPayload(sandboxExtractDir);
                if (extracted < 17)
                    throw new InvalidOperationException($"Expected >=17 extracted payload files, got {extracted}");
                report.Add($"[PASS] Extracted {extracted} embedded payload files cleanly to sandbox");

                File.WriteAllLines(Path.Combine(outDir, "smoke-report.txt"), report);
                Application.Current.Shutdown(0);
                Environment.Exit(0);
            }
            catch (Exception ex)
            {
                File.WriteAllText(Path.Combine(outDir, "smoke-error.txt"), ex.ToString());
                Application.Current.Shutdown(2);
                Environment.Exit(2);
            }
        }
    }
}
