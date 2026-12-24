#region ---------------------------------------------------------------- GUI (WPF)
# The WPF front end. It never touches the system itself: every scan, plan and change runs in the
# background runspace (76_jobs.ps1) and comes back as messages that a dispatcher timer drains.
# Rows of the check and plan grids show what each item does and its side effects as a tooltip
# ({Binding Tip}); the detail pane shows the same text with the undo path and sources.

# Icons are glyphs of Segoe Fluent Icons (Windows 11) with Segoe MDL2 Assets as the WPF fallback font (Windows 10);
# every code point used exists in both fonts with the same meaning, so no image files are needed (checked by pslint).
$script:PlMainXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Palisade - Windows security posture" Width="1340" Height="860" MinWidth="1000" MinHeight="640"
        WindowStartupLocation="CenterScreen" FontFamily="Segoe UI" FontSize="12" Background="{DynamicResource Pl.Win}" Foreground="{DynamicResource Pl.Text}">
  <Window.Resources>
    <!--PL-BASE-STYLES-->
    <Style TargetType="Button" BasedOn="{StaticResource PlButton}">
      <Setter Property="Padding" Value="12,6"/>
      <Setter Property="Margin" Value="0,4,8,4"/>
      <Setter Property="MinWidth" Value="80"/>
    </Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="{DynamicResource Pl.PrimaryBg}"/>
      <Setter Property="Foreground" Value="{DynamicResource Pl.PrimaryFg}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.PrimaryBorder}"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
    </Style>
    <Style x:Key="Icon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="Segoe Fluent Icons, Segoe MDL2 Assets"/>
      <Setter Property="FontSize" Value="14"/>
      <Setter Property="Margin" Value="0,0,6,0"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <!-- The note in an empty detail pane: shown while the text box it covers (its Tag) holds no text. -->
    <Style x:Key="EmptyNote" TargetType="TextBlock">
      <Setter Property="Foreground" Value="{DynamicResource Pl.Muted}"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="Margin" Value="12"/>
      <Setter Property="IsHitTestVisible" Value="False"/>
      <Setter Property="Visibility" Value="Collapsed"/>
      <Style.Triggers>
        <Trigger Property="Tag" Value=""><Setter Property="Visibility" Value="Visible"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="Hint" TargetType="TextBlock">
      <Setter Property="Foreground" Value="{DynamicResource Pl.Muted}"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
      <Setter Property="Margin" Value="4,4,0,4"/>
    </Style>
    <Style x:Key="TabIcon" TargetType="TextBlock" BasedOn="{StaticResource Icon}">
      <Setter Property="Foreground" Value="{DynamicResource Pl.Accent}"/>
    </Style>
    <Style TargetType="DataGrid" BasedOn="{StaticResource PlDataGrid}">
      <Setter Property="AutoGenerateColumns" Value="False"/>
      <Setter Property="IsReadOnly" Value="True"/>
      <Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/>
      <Setter Property="HorizontalGridLinesBrush" Value="{DynamicResource Pl.Line}"/>
      <Setter Property="AlternatingRowBackground" Value="{DynamicResource Pl.Alt}"/>
      <Setter Property="SelectionMode" Value="Extended"/>
      <Setter Property="Background" Value="{DynamicResource Pl.Surface}"/>
    </Style>
    <Style x:Key="StatusRow" TargetType="DataGridRow">
      <Style.Triggers>
        <DataTrigger Binding="{Binding Status}" Value="Fail"><Setter Property="Foreground" Value="{DynamicResource Pl.Fail}"/></DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="Warn"><Setter Property="Foreground" Value="{DynamicResource Pl.Warn}"/></DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="Pass"><Setter Property="Foreground" Value="{DynamicResource Pl.Pass}"/></DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="N/A"><Setter Property="Foreground" Value="{DynamicResource Pl.NA}"/></DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="NeedsAdmin"><Setter Property="Foreground" Value="{DynamicResource Pl.NeedsAdmin}"/></DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="Error"><Setter Property="Foreground" Value="{DynamicResource Pl.Error}"/></DataTrigger>
      </Style.Triggers>
    </Style>
    <Style TargetType="ToolTip" BasedOn="{StaticResource PlToolTip}">
      <Setter Property="MaxWidth" Value="520"/>
      <Setter Property="ContentTemplate">
        <Setter.Value>
          <DataTemplate><TextBlock Text="{Binding}" TextWrapping="Wrap"/></DataTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="CheckRow" TargetType="DataGridRow" BasedOn="{StaticResource StatusRow}">
      <Setter Property="AutomationProperties.Name" Value="{Binding Title}"/>
      <Setter Property="ToolTip" Value="{Binding Tip}"/>
      <Setter Property="ToolTipService.ShowDuration" Value="60000"/>
      <Setter Property="ToolTipService.InitialShowDelay" Value="700"/>
    </Style>
    <!-- Every row style gives its rows a name: a screen reader says the type of the row object otherwise. -->
    <Style x:Key="ToggleRow" TargetType="DataGridRow" BasedOn="{StaticResource StatusRow}">
      <Setter Property="AutomationProperties.Name" Value="{Binding Label}"/>
      <Setter Property="ToolTip" Value="{Binding Tip}"/>
      <Setter Property="ToolTipService.ShowDuration" Value="60000"/>
      <Setter Property="ToolTipService.InitialShowDelay" Value="700"/>
    </Style>
    <Style x:Key="TargetRow" TargetType="DataGridRow" BasedOn="{StaticResource StatusRow}">
      <Setter Property="AutomationProperties.Name" Value="{Binding Location}"/>
    </Style>
    <Style x:Key="CatRow" TargetType="DataGridRow">
      <Setter Property="AutomationProperties.Name" Value="{Binding Category}"/>
    </Style>
    <!-- The Hardened tick box of a setting row. It shows what the last read found, or the position it is ticked to:
         a click ticks or unticks it (Invoke-PlSwitchClick) and writes nothing, and a frame marks a tick that
         Review and apply has not made yet. The tooltip says what a click does or why the box cannot be clicked. -->
    <DataTemplate x:Key="SwitchCell">
      <Border BorderBrush="{DynamicResource Pl.Brand}" BorderThickness="{Binding SwitchEdge, Mode=OneWay, FallbackValue=0}" CornerRadius="3" Padding="4,2" HorizontalAlignment="Center" VerticalAlignment="Center">
        <CheckBox IsChecked="{Binding SwitchShow, Mode=OneWay, FallbackValue=False}" IsEnabled="{Binding SwitchCan, Mode=OneWay, FallbackValue=False}" ToolTip="{Binding SwitchHint}" ToolTipService.ShowOnDisabled="True" ToolTipService.ShowDuration="60000" VerticalAlignment="Center" AutomationProperties.Name="Hardened" AutomationProperties.HelpText="{Binding SwitchHint}"/>
      </Border>
    </DataTemplate>
    <Style x:Key="TipRow" TargetType="DataGridRow">
      <Setter Property="AutomationProperties.Name" Value="{Binding Name}"/>
      <Setter Property="ToolTip" Value="{Binding Tip}"/>
      <Setter Property="ToolTipService.ShowDuration" Value="60000"/>
      <Setter Property="ToolTipService.InitialShowDelay" Value="700"/>
    </Style>
    <Style x:Key="SevRow" TargetType="DataGridRow">
      <Setter Property="AutomationProperties.Name" Value="{Binding Name}"/>
      <Style.Triggers>
        <DataTrigger Binding="{Binding Severity}" Value="Critical"><Setter Property="Foreground" Value="{DynamicResource Pl.Fail}"/><Setter Property="FontWeight" Value="Bold"/></DataTrigger>
        <DataTrigger Binding="{Binding Severity}" Value="High"><Setter Property="Foreground" Value="{DynamicResource Pl.High}"/></DataTrigger>
        <DataTrigger Binding="{Binding Severity}" Value="Medium"><Setter Property="Foreground" Value="{DynamicResource Pl.Warn}"/></DataTrigger>
        <DataTrigger Binding="{Binding Severity}" Value="Info"><Setter Property="Foreground" Value="{DynamicResource Pl.Muted}"/></DataTrigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="DriftRow" TargetType="DataGridRow">
      <Setter Property="AutomationProperties.Name" Value="{Binding Setting}"/>
      <Style.Triggers>
        <DataTrigger Binding="{Binding Change}" Value="Changed"><Setter Property="Foreground" Value="{DynamicResource Pl.Warn}"/></DataTrigger>
        <DataTrigger Binding="{Binding Change}" Value="Only here"><Setter Property="Foreground" Value="{DynamicResource Pl.Info}"/></DataTrigger>
        <DataTrigger Binding="{Binding Change}" Value="Only in reference"><Setter Property="Foreground" Value="{DynamicResource Pl.Muted}"/></DataTrigger>
        <DataTrigger Binding="{Binding Change}" Value="Not compared"><Setter Property="Foreground" Value="{DynamicResource Pl.Muted}"/></DataTrigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="ResultRow" TargetType="DataGridRow">
      <Style.Triggers>
        <DataTrigger Binding="{Binding Result}" Value="Failed"><Setter Property="Foreground" Value="{DynamicResource Pl.Fail}"/></DataTrigger>
        <DataTrigger Binding="{Binding Result}" Value="NotEffective"><Setter Property="Foreground" Value="{DynamicResource Pl.Warn}"/></DataTrigger>
        <DataTrigger Binding="{Binding Trusted}" Value="False"><Setter Property="Background" Value="{DynamicResource Pl.Untrusted}"/></DataTrigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="BatchRow" TargetType="DataGridRow" BasedOn="{StaticResource ResultRow}">
      <Setter Property="AutomationProperties.Name" Value="{Binding Source}"/>
    </Style>
    <Style x:Key="EntryRow" TargetType="DataGridRow" BasedOn="{StaticResource ResultRow}">
      <Setter Property="AutomationProperties.Name" Value="{Binding Location}"/>
    </Style>
  </Window.Resources>
  <!--PL-FRAME-HEAD-->
  <DockPanel>
    <Border DockPanel.Dock="Top" Background="{DynamicResource Pl.Header}" Padding="16,12">
      <DockPanel>
        <StackPanel Orientation="Horizontal" DockPanel.Dock="Right" VerticalAlignment="Center" Margin="0,0,-8,0">
          <CheckBox x:Name="ChkSkipInv" ToolTip="Scan security settings only and skip the running and persistence inventory. Faster; the Running &amp; persistence tab is not read again and keeps what an earlier scan found." Content="Settings only (skip inventory)" Foreground="{DynamicResource Pl.HeaderFg}" VerticalAlignment="Center" Margin="0,0,12,0"/>
          <Button x:Name="BtnScan" ToolTip="Read every check and list what is running and persisting. Read-only: nothing on this PC is changed." AutomationProperties.Name="Scan" Style="{StaticResource Primary}"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE721;"/><TextBlock Text="Scan" VerticalAlignment="Center"/></StackPanel></Button>
          <Button x:Name="BtnExport" ToolTip="Save a report of the last scan: the full report or the parts you choose, as HTML, Markdown, text, CSV or JSON. Read-only." AutomationProperties.Name="Export report..."><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE74E;"/><TextBlock Text="Export report..." VerticalAlignment="Center"/></StackPanel></Button>
          <Button x:Name="BtnDataDir" ToolTip="Show the data folder: the change journal, reports and the log. Run as administrator it opens in a dialog of Palisade, as File Explorer may not read it." AutomationProperties.Name="Data folder"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE838;"/><TextBlock Text="Data folder" VerticalAlignment="Center"/></StackPanel></Button>
          <Button x:Name="BtnElevate" ToolTip="Restart Palisade as administrator. Needed to read some settings and to apply any change." AutomationProperties.Name="Restart as administrator" Visibility="Collapsed"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE7EF;"/><TextBlock Text="Restart as administrator" VerticalAlignment="Center"/></StackPanel></Button>
          <Button x:Name="BtnAbout" ToolTip="Show the version, the build, the SHA-256 of this file, where the data is kept and the everyday command lines." AutomationProperties.Name="About"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE946;"/><TextBlock Text="About" VerticalAlignment="Center"/></StackPanel></Button>
        </StackPanel>
        <DockPanel>
          <Path x:Name="ImgLogo" DockPanel.Dock="Left" Width="32" Height="38" Margin="0,0,12,0" Stretch="Uniform" VerticalAlignment="Center" Fill="{DynamicResource Pl.Brand}"/>
          <StackPanel Orientation="Vertical">
            <TextBlock Text="PALISADE" Foreground="{DynamicResource Pl.Brand}" FontSize="20" FontWeight="Bold"/>
            <TextBlock x:Name="TxtHost" Foreground="{DynamicResource Pl.HeaderFg}" TextWrapping="Wrap"/>
          </StackPanel>
        </DockPanel>
      </DockPanel>
    </Border>
    <Border DockPanel.Dock="Bottom" Background="{DynamicResource Pl.Bar}" Padding="12,6">
      <DockPanel>
        <ComboBox x:Name="CmbTheme" DockPanel.Dock="Right" Width="136" Margin="6,0,0,0" ToolTip="Choose the look of the window: follow the Windows app mode (light or dark), or always one theme: Light, Sand and Ocean are light; Graphite, Midnight and Forest are dark, and so are Cyberpunk (neon on night violet), Starship (a bridge console: orange and lavender on black) and Phosphor (a green-screen terminal). It applies at once and lasts until Palisade closes; -Theme sets it at start." AutomationProperties.Name="Theme"/>
        <TextBlock x:Name="TxtTheme" DockPanel.Dock="Right" Text="Theme" VerticalAlignment="Center" Margin="12,0,0,0"/>
        <ProgressBar x:Name="Prog" AutomationProperties.Name="Progress of the task" Width="280" Height="14" DockPanel.Dock="Right" VerticalAlignment="Center" Minimum="0" Maximum="100"/>
        <Button x:Name="BtnStop" DockPanel.Dock="Right" Visibility="Collapsed" Margin="0,0,12,0" ToolTip="Stop the scan or re-check that is running, after the check it is reading now. Nothing on this PC is changed, and the window keeps the answers it had before." AutomationProperties.Name="Stop"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE711;"/><TextBlock Text="Stop" VerticalAlignment="Center"/></StackPanel></Button>
        <TextBlock x:Name="TxtStatus" Text="Ready." VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/>
      </DockPanel>
    </Border>
    <!-- The ticked changes of the Hardened boxes, shown while there are any (Update-PlTickBar). -->
    <Border x:Name="BarTicks" DockPanel.Dock="Bottom" Visibility="Collapsed" Background="{DynamicResource Pl.Card}" BorderBrush="{DynamicResource Pl.Brand}" BorderThickness="4,0,0,0" Padding="12,4,4,4">
      <DockPanel>
        <Button x:Name="BtnTickClear" DockPanel.Dock="Right" ToolTip="Take every tick away. Nothing on this PC is changed." AutomationProperties.Name="Clear ticks"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8E6;"/><TextBlock Text="Clear ticks" VerticalAlignment="Center"/></StackPanel></Button>
        <Button x:Name="BtnTickReview" DockPanel.Dock="Right" Style="{StaticResource Primary}" ToolTip="Plan every ticked change and show them in one review, with the value before and after. Nothing is written until you click Apply there, and Cancel keeps the ticks." AutomationProperties.Name="Review and apply..."><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8FF;"/><TextBlock Text="Review and apply..." VerticalAlignment="Center"/></StackPanel></Button>
        <TextBlock x:Name="TxtTicks" VerticalAlignment="Center" TextWrapping="Wrap" Margin="0,0,12,0"/>
      </DockPanel>
    </Border>
    <!-- Each tab that lists rows has the same order: what the list shows (search first), then what to do with the selected rows,
         its primary command first, then a sentence on how a row opens. One button of a tab is primary (xamlcheck X14). The list
         and its detail pane share the height of the tab, so a small window still shows rows of both. A column of a fixed width
         keeps it as its minimum: WPF would otherwise squeeze it to a few letters when the window is narrow, and the list scrolls
         sideways instead. -->
    <TabControl x:Name="Tabs" Margin="12">
      <TabItem AutomationProperties.Name="Overview"><TabItem.Header><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource TabIcon}" Text="&#xE80F;"/><TextBlock Text="Overview" VerticalAlignment="Center"/></StackPanel></TabItem.Header>
        <Grid Margin="12">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="2*" MinHeight="224"/><RowDefinition Height="3*" MinHeight="110"/></Grid.RowDefinitions>
          <WrapPanel x:Name="Cards" Grid.Row="0"/>
          <GroupBox Grid.Row="1" Margin="0,4,0,12" Header="Hardening profiles: pick one, preview the changes, then approve them">
            <DockPanel>
              <WrapPanel DockPanel.Dock="Top" Margin="0,-4,0,4">
                <Button x:Name="BtnProfilePreview" ToolTip="Build the plan for the selected profile and open the review: every change with its before and after values and side effects. Nothing changes until you approve it." AutomationProperties.Name="Preview profile changes..." Style="{StaticResource Primary}"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8FF;"/><TextBlock Text="Preview changes..." VerticalAlignment="Center"/></StackPanel></Button>
                <Button x:Name="BtnProfileOpen" ToolTip="Load a profile file (.json, format palisade.profile/1) from anywhere, check it and preview its changes. Profile files can only pick checks Palisade already has." AutomationProperties.Name="Load profile file..."><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8E5;"/><TextBlock Text="Load profile file..." VerticalAlignment="Center"/></StackPanel></Button>
                <Button x:Name="BtnProfileFolder" ToolTip="Show the Profiles folder in the data folder. Profile files saved there, or in the profiles folder next to Palisade.ps1, appear in this list." AutomationProperties.Name="Open profiles folder"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE838;"/><TextBlock Text="Profiles folder" VerticalAlignment="Center"/></StackPanel></Button>
                <Button x:Name="BtnProfileReload" ToolTip="Read the profile folders again, for example after editing a profile file. Read-only." AutomationProperties.Name="Reload profiles"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE72C;"/><TextBlock Text="Reload" VerticalAlignment="Center"/></StackPanel></Button>
              </WrapPanel>
              <DataGrid x:Name="GridProfiles" RowStyle="{StaticResource TipRow}" SelectionMode="Single" AutomationProperties.Name="Hardening profiles">
                <DataGrid.Columns>
                  <DataGridTextColumn Header="Profile" Binding="{Binding Name}" Width="170" MinWidth="170"/>
                  <DataGridTextColumn Header="Checks" Binding="{Binding CheckCount}" Width="60" MinWidth="60"/>
                  <DataGridTextColumn Header="Not passing" Binding="{Binding NotPassing}" Width="85" MinWidth="85"/>
                  <DataGridTextColumn Header="Source" Binding="{Binding SourceText}" Width="120" MinWidth="120"/>
                  <DataGridTextColumn Header="What it is for" Binding="{Binding Description}" Width="*" MinWidth="200"/>
                </DataGrid.Columns>
              </DataGrid>
            </DockPanel>
          </GroupBox>
          <Grid Grid.Row="2">
            <Grid.ColumnDefinitions><ColumnDefinition Width="3*"/><ColumnDefinition Width="2*"/></Grid.ColumnDefinitions>
            <GroupBox Header="Top findings: tick what to fix, then Review and apply at the bottom; double-click a row for its details" Grid.Column="0" Margin="0,0,12,0">
              <DataGrid x:Name="GridTop" AutomationProperties.Name="Top findings" RowStyle="{StaticResource CheckRow}">
                <DataGrid.Columns>
                  <DataGridTemplateColumn Header="Hardened" Width="70" MinWidth="70" SortMemberPath="SwitchOn" CellTemplate="{StaticResource SwitchCell}" ToolTipService.ToolTip="Ticked: every setting of the check has a value that passes. A click ticks or unticks the box and writes nothing: a frame marks the change, and Review and apply, in the bar at the bottom of the window, shows every ticked change in one review. Nothing is written until you click Apply there. A greyed box cannot be switched here; point at it to see why."/>
                  <DataGridTextColumn Header="Status" Binding="{Binding Status}" SortMemberPath="StatusRank" Width="60" MinWidth="60"/>
                  <DataGridTextColumn Header="Severity" Binding="{Binding Severity}" SortMemberPath="SevRank" Width="65" MinWidth="65"/>
                  <DataGridTextColumn Header="ID" Binding="{Binding Id}" Width="105" MinWidth="105"/>
                  <DataGridTextColumn Header="Check" Binding="{Binding Title}" Width="3*" MinWidth="160"/>
                  <DataGridTextColumn Header="Current" Binding="{Binding Current}" Width="2*" MinWidth="120"/>
                </DataGrid.Columns>
              </DataGrid>
            </GroupBox>
            <GroupBox Header="By category: double-click to list that category" Grid.Column="1">
              <DataGrid x:Name="GridCats" AutomationProperties.Name="Checks by category" RowStyle="{StaticResource CatRow}">
                <DataGrid.Columns>
                  <DataGridTextColumn Header="Category" Binding="{Binding Category}" Width="*" MinWidth="140"/>
                  <DataGridTextColumn Header="Fail" Binding="{Binding Fail}" Width="45" MinWidth="45"/>
                  <DataGridTextColumn Header="Warn" Binding="{Binding Warn}" Width="45" MinWidth="45"/>
                  <DataGridTextColumn Header="Pass" Binding="{Binding Pass}" Width="45" MinWidth="45"/>
                  <DataGridTextColumn Header="Other" Binding="{Binding Other}" Width="45" MinWidth="45"/>
                </DataGrid.Columns>
              </DataGrid>
            </GroupBox>
          </Grid>
        </Grid>
      </TabItem>
      <TabItem AutomationProperties.Name="Security settings"><TabItem.Header><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource TabIcon}" Text="&#xEA18;"/><TextBlock Text="Security settings" VerticalAlignment="Center"/></StackPanel></TabItem.Header>
        <Grid Margin="12">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="2*" MinHeight="120"/><RowDefinition Height="5"/><RowDefinition Height="*" MinHeight="96"/></Grid.RowDefinitions>
          <WrapPanel Grid.Row="0" Margin="0,-4,0,0">
            <TextBlock Text="Search" VerticalAlignment="Center" Margin="0,4,6,4"/>
            <TextBox x:Name="TxtCheckSearch" AutomationProperties.Name="Search the checks" ToolTip="Finds checks by id, title, current value, ATT&amp;CK technique or category. Several check ids, separated by commas or spaces, find each of them; Ctrl+A in the list then selects them all, for Harden selected or Revert selected." Width="180" Margin="0,4,12,4" VerticalContentAlignment="Center"/>
            <TextBlock Text="Category" VerticalAlignment="Center" Margin="0,4,6,4"/>
            <ComboBox x:Name="CmbCat" AutomationProperties.Name="Category" ToolTip="Show only the checks in one category." Width="200" Margin="0,4,12,4"/>
            <TextBlock Text="Status" VerticalAlignment="Center" Margin="0,4,6,4"/>
            <ComboBox x:Name="CmbStatus" AutomationProperties.Name="Status" ToolTip="Show only the checks with this status." Width="110" Margin="0,4,12,4"/>
            <CheckBox x:Name="ChkChanged" ToolTip="Show only the checks whose current value differs from the Windows default." Content="Changed from Windows default" VerticalAlignment="Center" Margin="0,4,12,4"/>
            <CheckBox x:Name="ChkOtherWin" Visibility="Collapsed" ToolTip="List the checks too whose setting only another version of Windows has. They are N/A on this PC and nothing can be changed there. A search and the status N/A list them in any case." Content="Other Windows versions" VerticalAlignment="Center" Margin="0,4,12,4"/>
          </WrapPanel>
          <WrapPanel Grid.Row="1" Margin="0,0,0,8">
            <Button x:Name="BtnHarden" ToolTip="Plan the recommended value for the selected checks. A review shows before, after and side effects; nothing changes until you approve." AutomationProperties.Name="Harden selected..." Style="{StaticResource Primary}"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE72E;"/><TextBlock Text="Harden selected..." VerticalAlignment="Center"/></StackPanel></Button>
            <Button x:Name="BtnDefault" ToolTip="Plan a return to the Windows default for the selected checks. This can lower protection, so a review opens first." AutomationProperties.Name="Revert selected to Windows default..."><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE777;"/><TextBlock Text="Revert selected to Windows default..." VerticalAlignment="Center"/></StackPanel></Button>
            <Button x:Name="BtnRecheck" ToolTip="Read the selected checks again without a full scan. Read-only." AutomationProperties.Name="Re-check selected"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE72C;"/><TextBlock Text="Re-check selected" VerticalAlignment="Center"/></StackPanel></Button>
            <Button x:Name="BtnSaveProfile" ToolTip="Save the selected checks as a profile file (recommended values) so you can preview and apply the same set later, here or on another PC, from the window or with -Profile. Nothing on this PC changes." AutomationProperties.Name="Save selection as profile..."><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE74E;"/><TextBlock Text="Save as profile..." VerticalAlignment="Center"/></StackPanel></Button>
            <Button x:Name="BtnCheckItem" ToolTip="Open the selected check: what it is, its current value, and every way to change it, each with the value it would write. The same as Alt+Enter on the row, or the first entry of its right-click menu." AutomationProperties.Name="Details and actions"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8FF;"/><TextBlock Text="Details and actions" VerticalAlignment="Center"/></StackPanel></Button>
            <TextBlock Style="{StaticResource Hint}" Text="Tick the Hardened boxes of what to change, then Review and apply in the bar at the bottom: nothing is written before that review. The buttons act on the selected rows; a double-click or Enter opens a row, and a right-click lists its commands."/>
          </WrapPanel>
          <DataGrid x:Name="GridChecks" AutomationProperties.Name="Security settings" Grid.Row="2" RowStyle="{StaticResource CheckRow}">
            <DataGrid.Columns>
              <DataGridTemplateColumn Header="Hardened" Width="70" MinWidth="70" SortMemberPath="SwitchOn" CellTemplate="{StaticResource SwitchCell}" ToolTipService.ToolTip="Ticked: every setting of the check has a value that passes. A click ticks or unticks the box and writes nothing: a frame marks the change, and Review and apply, in the bar at the bottom of the window, shows every ticked change in one review. Nothing is written until you click Apply there. A greyed box cannot be switched here; point at it to see why."/>
              <DataGridTextColumn Header="Status" Binding="{Binding Status}" SortMemberPath="StatusRank" Width="62" MinWidth="62"/>
              <DataGridTextColumn Header="Severity" Binding="{Binding Severity}" SortMemberPath="SevRank" Width="62" MinWidth="62"/>
              <DataGridTextColumn Header="ID" Binding="{Binding Id}" Width="105" MinWidth="105"/>
              <DataGridTextColumn Header="Check" Binding="{Binding Title}" Width="2*" MinWidth="180"/>
              <DataGridTextColumn Header="Current" Binding="{Binding Current}" Width="*" MinWidth="110"/>
              <DataGridTextColumn Header="Recommended" Binding="{Binding Recommended}" Width="*" MinWidth="110"/>
              <DataGridTextColumn Header="Windows default" Binding="{Binding Default}" Width="*" MinWidth="110"/>
              <DataGridTextColumn Header="Vs default" Binding="{Binding DefaultState}" Width="70" MinWidth="70"/>
              <DataGridTextColumn Header="Impact" Binding="{Binding Impact}" Width="72" MinWidth="72"/>
              <DataGridCheckBoxColumn Header="Needs restart" Binding="{Binding Reboot, Mode=OneWay}" Width="104" MinWidth="104" IsReadOnly="True" ElementStyle="{StaticResource PlGridCheck}" CellStyle="{StaticResource PlMarkCell}" ToolTipService.ToolTip="Read only: it reports something and cannot be clicked. A check mark means Windows must restart before this change takes full effect. Palisade never restarts the computer itself: after applying, it says when a restart is needed."/>
              <DataGridTextColumn Header="Category" Binding="{Binding CategoryName}" Width="150" MinWidth="150"/>
            </DataGrid.Columns>
          </DataGrid>
          <GridSplitter Grid.Row="3" Height="5" HorizontalAlignment="Stretch" Background="{DynamicResource Pl.Split}"/>
          <Grid Grid.Row="4">
            <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
            <TextBox x:Name="TxtCheckDetail" AutomationProperties.Name="Details of the selected check" Grid.Column="0" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" Margin="0,0,6,0"/>
            <TextBlock Grid.Column="0" Style="{StaticResource EmptyNote}" Tag="{Binding Text, ElementName=TxtCheckDetail}" Text="Select a check to read what it does, the side effects people may notice, how to undo it, why it matters and its sources. The settings it reads are listed on the right."/>
            <DataGrid x:Name="GridTargets" AutomationProperties.Name="Settings of the selected check" Grid.Column="1" RowStyle="{StaticResource TargetRow}">
              <DataGrid.Columns>
                <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="55" MinWidth="55"/>
                <DataGridTextColumn Header="Setting" Binding="{Binding Location}" Width="2*" MinWidth="150"/>
                <DataGridTextColumn Header="Current" Binding="{Binding Current}" Width="*" MinWidth="90"/>
                <DataGridTextColumn Header="Recommended" Binding="{Binding Recommended}" Width="*" MinWidth="90"/>
                <DataGridTextColumn Header="Default" Binding="{Binding Default}" Width="*" MinWidth="90"/>
              </DataGrid.Columns>
            </DataGrid>
          </Grid>
        </Grid>
      </TabItem>
      <TabItem AutomationProperties.Name="Quick hardening"><TabItem.Header><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource TabIcon}" Text="&#xE945;"/><TextBlock Text="Quick hardening" VerticalAlignment="Center"/></StackPanel></TabItem.Header>
        <Grid Margin="12">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
          <WrapPanel Grid.Row="0" Margin="0,-4,0,0">
            <TextBlock Text="Search" VerticalAlignment="Center" Margin="0,4,6,4"/>
            <TextBox x:Name="TxtToggleSearch" AutomationProperties.Name="Search the switches" ToolTip="Finds switches by name, check id, status, severity or current value. Several check ids, separated by commas or spaces, find each of them." Width="180" Margin="0,4,12,4" VerticalContentAlignment="Center"/>
            <CheckBox x:Name="ChkToggleOther" Visibility="Collapsed" ToolTip="List the switches too whose setting only another version of Windows has. They are N/A on this PC and nothing can be changed there. A search lists them in any case." Content="Other Windows versions" VerticalAlignment="Center" Margin="0,4,12,4"/>
          </WrapPanel>
          <TextBlock Grid.Row="1" Style="{StaticResource Hint}" Margin="0,0,0,12"
            Text="Each box shows the last scan. Tick it for the hardened value; untick it for the Windows default, or to switch the feature back on (Remote Desktop, for example). Review and apply, in the bar at the bottom, shows every ticked change in one before/after review, and the Changes tab can undo each one. A greyed box says why when you point at it; a double-click or Enter opens a row."/>
          <DataGrid x:Name="GridToggles" AutomationProperties.Name="Switches" Grid.Row="2" RowStyle="{StaticResource ToggleRow}" SelectionMode="Single">
            <DataGrid.Columns>
              <DataGridTemplateColumn Header="Hardened" Width="70" MinWidth="70" SortMemberPath="SwitchOn" CellTemplate="{StaticResource SwitchCell}" ToolTipService.ToolTip="Ticked: every setting of the check has a value that passes. A click ticks or unticks the box and writes nothing: a frame marks the change, and Review and apply, in the bar at the bottom of the window, shows every ticked change in one review. Nothing is written until you click Apply there. A greyed box cannot be switched here; point at it to see why."/>
              <DataGridTextColumn Header="Setting" Binding="{Binding Label}" Width="250" MinWidth="250"/>
              <DataGridTextColumn Header="Status" Binding="{Binding Status}" SortMemberPath="StatusRank" Width="60" MinWidth="60"/>
              <DataGridTextColumn Header="Severity" Binding="{Binding Severity}" SortMemberPath="SevRank" Width="62" MinWidth="62"/>
              <DataGridTextColumn Header="Current" Binding="{Binding Current}" Width="220" MinWidth="220"/>
              <DataGridTextColumn Header="Impact" Binding="{Binding Impact}" Width="72" MinWidth="72"/>
              <DataGridCheckBoxColumn Header="Needs restart" Binding="{Binding Reboot, Mode=OneWay}" Width="104" MinWidth="104" IsReadOnly="True" ElementStyle="{StaticResource PlGridCheck}" CellStyle="{StaticResource PlMarkCell}" ToolTipService.ToolTip="Read only: it reports something and cannot be clicked. A check mark means Windows must restart before this change takes full effect. Palisade never restarts the computer itself: after applying, it says when a restart is needed."/>
              <DataGridTextColumn Header="Side effects you may notice" Binding="{Binding SideEffects}" Width="*" MinWidth="200"/>
            </DataGrid.Columns>
          </DataGrid>
        </Grid>
      </TabItem>
      <TabItem AutomationProperties.Name="Running &amp; persistence"><TabItem.Header><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource TabIcon}" Text="&#xE7C4;"/><TextBlock Text="Running &amp; persistence" VerticalAlignment="Center"/></StackPanel></TabItem.Header>
        <Grid Margin="12">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="2*" MinHeight="120"/><RowDefinition Height="5"/><RowDefinition Height="*" MinHeight="96"/></Grid.RowDefinitions>
          <WrapPanel Grid.Row="0" Margin="0,-4,0,0">
            <TextBlock Text="Search" VerticalAlignment="Center" Margin="0,4,6,4"/>
            <TextBox x:Name="TxtInvSearch" AutomationProperties.Name="Search the inventory" Width="180" Margin="0,4,12,4" VerticalContentAlignment="Center"/>
            <TextBlock Text="Kind" VerticalAlignment="Center" Margin="0,4,6,4"/>
            <ComboBox x:Name="CmbKind" AutomationProperties.Name="Kind" ToolTip="Show only one kind of item, such as services, drivers, scheduled tasks or autostart entries." Width="120" Margin="0,4,12,4"/>
            <CheckBox x:Name="ChkNonDefault" ToolTip="Hide items that ship with Windows and are expected to be there. An item that a check reports is always listed." Content="Not default Windows only" VerticalAlignment="Center" Margin="0,4,12,4" IsChecked="True"/>
            <CheckBox x:Name="ChkFlagged" ToolTip="Show only items flagged with severity Low or higher." Content="Flagged only (Low and above)" VerticalAlignment="Center" Margin="0,4,12,4"/>
          </WrapPanel>
          <WrapPanel Grid.Row="1" Margin="0,0,0,8">
            <Button x:Name="BtnInvItem" ToolTip="Open the selected item: what it is, why it is flagged, and every way to change it (disable, enable, remove, or the Windows console that does the rest). The same as double-clicking the row or pressing Enter." AutomationProperties.Name="Details and actions" Style="{StaticResource Primary}"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8FF;"/><TextBlock Text="Details and actions" VerticalAlignment="Center"/></StackPanel></Button>
            <Button x:Name="BtnOpenLoc" ToolTip="Open the selected item's file location in File Explorer." AutomationProperties.Name="Open file location"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE838;"/><TextBlock Text="Open file location" VerticalAlignment="Center"/></StackPanel></Button>
            <Button x:Name="BtnCopyInv" ToolTip="Copy the details of the selected items to the clipboard." AutomationProperties.Name="Copy details"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8C8;"/><TextBlock Text="Copy details" VerticalAlignment="Center"/></StackPanel></Button>
            <TextBlock Text="Action" VerticalAlignment="Center" Margin="4,4,6,4"/>
            <ComboBox x:Name="CmbInvAction" AutomationProperties.Name="Action" ToolTip="Choose what to do with the selected items, such as disabling a service, task, autostart entry or firewall rule." Width="210" Margin="0,4,8,4"/>
            <Button x:Name="BtnInvAction" ToolTip="Review the chosen action first. Disabling or removing an entry stops it from running and can break the software that installed it; every action is journaled and can be restored." AutomationProperties.Name="Review action..."><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8FF;"/><TextBlock Text="Review action..." VerticalAlignment="Center"/></StackPanel></Button>
            <TextBlock Style="{StaticResource Hint}" Text="A double-click, Enter or a right-click opens one item with every way to change it. The Action list and Review action act on every selected row."/>
          </WrapPanel>
          <DataGrid x:Name="GridInv" AutomationProperties.Name="Running and persistence items" Grid.Row="2" RowStyle="{StaticResource SevRow}">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Severity" Binding="{Binding Severity}" SortMemberPath="SevRank" Width="62" MinWidth="62"/>
              <DataGridTextColumn Header="Kind" Binding="{Binding Kind}" Width="85" MinWidth="85"/>
              <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="2*" MinWidth="150"/>
              <DataGridTextColumn Header="Origin" Binding="{Binding Origin}" Width="95" MinWidth="95"/>
              <DataGridTextColumn Header="Signer" Binding="{Binding Publisher}" Width="140" MinWidth="140"/>
              <DataGridTextColumn Header="State" Binding="{Binding State}" Width="110" MinWidth="110"/>
              <DataGridTextColumn Header="User" Binding="{Binding User}" Width="110" MinWidth="110"/>
              <DataGridTextColumn Header="Path" Binding="{Binding Path}" Width="2*" MinWidth="160"/>
              <DataGridTextColumn Header="Why flagged" Binding="{Binding Reasons}" Width="3*" MinWidth="160"/>
            </DataGrid.Columns>
          </DataGrid>
          <GridSplitter Grid.Row="3" Height="5" HorizontalAlignment="Stretch" Background="{DynamicResource Pl.Split}"/>
          <TextBox x:Name="TxtInvDetail" AutomationProperties.Name="Details of the selected item" Grid.Row="4" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" FontFamily="Consolas"/>
          <TextBlock Grid.Row="4" Style="{StaticResource EmptyNote}" Tag="{Binding Text, ElementName=TxtInvDetail}" Text="Select an item to read what it is, its signature and path, each reason it is flagged and the check that reports it."/>
        </Grid>
      </TabItem>
      <TabItem AutomationProperties.Name="Changes"><TabItem.Header><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource TabIcon}" Text="&#xE81C;"/><TextBlock Text="Changes" VerticalAlignment="Center"/></StackPanel></TabItem.Header>
        <Grid Margin="12">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*" MinHeight="100"/><RowDefinition Height="5"/><RowDefinition Height="*" MinHeight="100"/></Grid.RowDefinitions>
          <DockPanel Grid.Row="0" Margin="0,-4,0,0">
            <WrapPanel DockPanel.Dock="Right">
              <Button x:Name="BtnJrnReload" ToolTip="Reload the change journal from disk and verify its hash chain." AutomationProperties.Name="Reload journal"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE72C;"/><TextBlock Text="Reload journal" VerticalAlignment="Center"/></StackPanel></Button>
              <Button x:Name="BtnJrnOpen" ToolTip="Open a change file exported from this or another PC, to restore or replay its entries." AutomationProperties.Name="Open change file..."><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8E5;"/><TextBlock Text="Open change file..." VerticalAlignment="Center"/></StackPanel></Button>
              <Button x:Name="BtnJrnReport" ToolTip="Open the HTML report of applied changes with their before and after values." AutomationProperties.Name="Open change report"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE9F9;"/><TextBlock Text="Open change report" VerticalAlignment="Center"/></StackPanel></Button>
            </WrapPanel>
            <WrapPanel>
              <Button x:Name="BtnRestore" ToolTip="Undo the selected changes by writing back the recorded before values. A review opens first; the protection those changes added goes away again." AutomationProperties.Name="Restore selected (undo)..." Style="{StaticResource Primary}"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE7A7;"/><TextBlock Text="Restore selected (undo)..." VerticalAlignment="Center"/></StackPanel></Button>
              <Button x:Name="BtnReplay" ToolTip="Apply the selected recorded changes again, for example on another PC. A review opens first, and the original side effects come back." AutomationProperties.Name="Replay selected (re-apply)..."><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE7A6;"/><TextBlock Text="Replay selected (re-apply)..." VerticalAlignment="Center"/></StackPanel></Button>
              <Button x:Name="BtnJrnExport" ToolTip="Save the selected journal entries to a change file that can be replayed elsewhere." AutomationProperties.Name="Export selected..."><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE74E;"/><TextBlock Text="Export selected..." VerticalAlignment="Center"/></StackPanel></Button>
              <Button x:Name="BtnEntryItem" ToolTip="Open the selected change (or, when no change is selected, the selected batch): what was written, and the commands that restore it or apply it again. The same as double-clicking the row or pressing Enter." AutomationProperties.Name="Details and actions"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8FF;"/><TextBlock Text="Details and actions" VerticalAlignment="Center"/></StackPanel></Button>
            </WrapPanel>
          </DockPanel>
          <WrapPanel Grid.Row="1" Margin="0,0,0,8">
            <CheckBox x:Name="ChkAllowUntrusted" ToolTip="Allow restoring or replaying entries that fail the integrity or allowlist check. Use only with change files you trust." Content="Allow entries that fail the allowlist or integrity check (advanced)" VerticalAlignment="Center" Margin="0,4,12,4"/>
            <TextBlock Style="{StaticResource Hint}" Text="Select a batch to list its changes below. A double-click, Enter or a right-click opens a batch or a change with its commands."/>
          </WrapPanel>
          <TextBlock x:Name="TxtJournal" Grid.Row="2" TextWrapping="Wrap" Margin="0,0,0,8"/>
          <DataGrid x:Name="GridBatches" AutomationProperties.Name="Batches of changes" Grid.Row="3" RowStyle="{StaticResource BatchRow}">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Time (UTC)" Binding="{Binding Time}" Width="170" MinWidth="170"/>
              <DataGridTextColumn Header="Source" Binding="{Binding Source}" Width="*" MinWidth="160"/>
              <DataGridTextColumn Header="Action" Binding="{Binding Action}" Width="80" MinWidth="80"/>
              <DataGridTextColumn Header="Changes" Binding="{Binding Count}" Width="70" MinWidth="70"/>
              <DataGridTextColumn Header="Applied" Binding="{Binding Applied}" Width="70" MinWidth="70"/>
              <DataGridTextColumn Header="Not effective" Binding="{Binding NotEffective}" Width="95" MinWidth="95"/>
              <DataGridTextColumn Header="Failed" Binding="{Binding Failed}" Width="60" MinWidth="60"/>
              <DataGridCheckBoxColumn Header="Trusted" Binding="{Binding Trusted, Mode=OneWay}" Width="76" MinWidth="76" IsReadOnly="True" ElementStyle="{StaticResource PlGridCheck}" CellStyle="{StaticResource PlMarkCell}" ToolTipService.ToolTip="Read only: it reports something and cannot be clicked. A check mark means the batch passed the integrity check: no entry was changed after Palisade wrote it (each entry holds the hash of the one before), and the change history file is owned by Administrators or SYSTEM. No mark: the row is shaded, and its changes start unticked when you restore or replay them."/>
              <DataGridTextColumn Header="Computer" Binding="{Binding Computer}" Width="120" MinWidth="120"/>
              <DataGridTextColumn Header="User" Binding="{Binding User}" Width="150" MinWidth="150"/>
            </DataGrid.Columns>
          </DataGrid>
          <GridSplitter Grid.Row="4" Height="5" HorizontalAlignment="Stretch" Background="{DynamicResource Pl.Split}"/>
          <DataGrid x:Name="GridEntries" AutomationProperties.Name="Changes of the selected batches" Grid.Row="5" RowStyle="{StaticResource EntryRow}">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Time (UTC)" Binding="{Binding Time}" Width="150" MinWidth="150"/>
              <DataGridTextColumn Header="Action" Binding="{Binding Action}" Width="70" MinWidth="70"/>
              <DataGridTextColumn Header="Check" Binding="{Binding CheckId}" Width="100" MinWidth="100"/>
              <DataGridTextColumn Header="Setting" Binding="{Binding Location}" Width="*" MinWidth="160"/>
              <DataGridTextColumn Header="Before" Binding="{Binding Before}" Width="170" MinWidth="170"/>
              <DataGridTextColumn Header="After" Binding="{Binding After}" Width="170" MinWidth="170"/>
              <DataGridTextColumn Header="Read back" Binding="{Binding ReadBack}" Width="170" MinWidth="170"/>
              <DataGridTextColumn Header="Result" Binding="{Binding Result}" Width="85" MinWidth="85"/>
              <DataGridCheckBoxColumn Header="Can undo" Binding="{Binding Reversible, Mode=OneWay}" Width="84" MinWidth="84" IsReadOnly="True" ElementStyle="{StaticResource PlGridCheck}" CellStyle="{StaticResource PlMarkCell}" ToolTipService.ToolTip="Read only: it reports something and cannot be clicked. A check mark means the entry holds the value from before the change, so Restore can put it back. No mark: the change was one way (a removed Store app, an ended process, a removed file share or WMI subscription, a cleared password), and Restore skips it."/>
            </DataGrid.Columns>
          </DataGrid>
        </Grid>
      </TabItem>
      <TabItem AutomationProperties.Name="Compare with reference"><TabItem.Header><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource TabIcon}" Text="&#xE8AB;"/><TextBlock Text="Compare with reference" VerticalAlignment="Center"/></StackPanel></TabItem.Header>
        <Grid Margin="12">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
          <WrapPanel Grid.Row="0" Margin="0,-4,0,0">
            <TextBlock Text="Search" VerticalAlignment="Center" Margin="0,4,6,4"/>
            <TextBox x:Name="TxtSnapSearch" AutomationProperties.Name="Search the differences" Width="200" Margin="0,4,12,4" VerticalContentAlignment="Center"/>
            <TextBlock Text="Area" VerticalAlignment="Center" Margin="0,4,6,4"/>
            <ComboBox x:Name="CmbSnapArea" AutomationProperties.Name="Area" ToolTip="Show only one area of differences." Width="130" Margin="0,4,12,4"/>
          </WrapPanel>
          <WrapPanel Grid.Row="1" Margin="0,0,0,8">
            <Button x:Name="BtnSnapCompare" ToolTip="Compare this PC with a saved reference snapshot and list what differs. Read-only." AutomationProperties.Name="Compare with a reference..." Style="{StaticResource Primary}"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8AB;"/><TextBlock Text="Compare with a reference..." VerticalAlignment="Center"/></StackPanel></Button>
            <Button x:Name="BtnSnapSave" ToolTip="Save this PC's settings and inventory as a reference snapshot. Read-only." AutomationProperties.Name="Save this PC as a reference..."><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE722;"/><TextBlock Text="Save this PC as a reference..." VerticalAlignment="Center"/></StackPanel></Button>
            <Button x:Name="BtnSnapExport" ToolTip="Save every difference of this comparison, also the ones a filter hides, as an HTML report with a CSV file next to it." AutomationProperties.Name="Export differences..."><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE74E;"/><TextBlock Text="Export differences..." VerticalAlignment="Center"/></StackPanel></Button>
            <TextBlock Style="{StaticResource Hint}" Text="A double-click or Enter on a difference opens the check that writes that setting."/>
          </WrapPanel>
          <TextBlock x:Name="TxtSnap" Grid.Row="2" TextWrapping="Wrap" Margin="0,0,0,8" Foreground="{DynamicResource Pl.Muted}"
            Text="Microsoft does not publish a complete list of Windows defaults. To see every setting on this PC that differs from stock Windows, save a reference on a freshly installed Windows of the same build and edition (Save this PC as a reference), then compare this PC with that file. Settings, policy values, services, audit and security policy, Defender, firewall, optional features and scheduled tasks are compared."/>
          <DataGrid x:Name="GridDrift" AutomationProperties.Name="Differences from the reference" Grid.Row="3" RowStyle="{StaticResource DriftRow}">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Change" Binding="{Binding Change}" Width="115" MinWidth="115"/>
              <DataGridTextColumn Header="Area" Binding="{Binding Area}" Width="90" MinWidth="90"/>
              <DataGridTextColumn Header="Setting" Binding="{Binding Setting}" Width="2*" MinWidth="200"/>
              <DataGridTextColumn Header="Reference" Binding="{Binding Reference}" Width="*" MinWidth="140"/>
              <DataGridTextColumn Header="This computer" Binding="{Binding Current}" Width="*" MinWidth="140"/>
              <DataGridTextColumn Header="Check" Binding="{Binding CheckId}" Width="95" MinWidth="95"/>
            </DataGrid.Columns>
          </DataGrid>
        </Grid>
      </TabItem>
      <TabItem AutomationProperties.Name="Log"><TabItem.Header><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource TabIcon}" Text="&#xE8FD;"/><TextBlock Text="Log" VerticalAlignment="Center"/></StackPanel></TabItem.Header>
        <DockPanel Margin="12">
          <StackPanel DockPanel.Dock="Top" Orientation="Horizontal" Margin="0,-4,0,8">
            <Button x:Name="BtnOpenLog" ToolTip="Open the Palisade log file." AutomationProperties.Name="Open log file"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8E5;"/><TextBlock Text="Open log file" VerticalAlignment="Center"/></StackPanel></Button>
          </StackPanel>
          <TextBox x:Name="TxtLog" AutomationProperties.Name="Log" IsReadOnly="True" FontFamily="Consolas" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"/>
        </DockPanel>
      </TabItem>
    </TabControl>
  </DockPanel>
  <!--PL-FRAME-TAIL-->
</Window>
'@

# The columns of the list of changes have a least width (1.35.0, R-563). Setting takes what the others leave ("*"), and WPF
# gives a "*" column nothing but its MinWidth once the fixed ones fill the window: at the width the window opens with
# (1180) the name of the setting, the one thing to judge a change by, had 60 pixels, measured with 23 changes in
# Windows PowerShell 5.1 and PowerShell 7. With 260 for Setting alone WPF took the room from the others instead and cut their
# headings, so each has the width its heading needs; what does not fit is reached by scrolling sideways.
$script:PlReviewXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Review changes" Width="1180" Height="620" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="12" Background="{DynamicResource Pl.Win}" Foreground="{DynamicResource Pl.Text}">
  <Window.Resources>
    <!--PL-BASE-STYLES-->
    <Style TargetType="Button" BasedOn="{StaticResource PlButton}"><Setter Property="Padding" Value="12,6"/><Setter Property="Margin" Value="8,0,0,0"/><Setter Property="MinWidth" Value="80"/></Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="{DynamicResource Pl.PrimaryBg}"/>
      <Setter Property="Foreground" Value="{DynamicResource Pl.PrimaryFg}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.PrimaryBorder}"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
    </Style>
    <Style x:Key="Icon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="Segoe Fluent Icons, Segoe MDL2 Assets"/>
      <Setter Property="FontSize" Value="14"/>
      <Setter Property="Margin" Value="0,0,6,0"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style TargetType="ToolTip" BasedOn="{StaticResource PlToolTip}">
      <Setter Property="MaxWidth" Value="520"/>
      <Setter Property="ContentTemplate">
        <Setter.Value>
          <DataTemplate><TextBlock Text="{Binding}" TextWrapping="Wrap"/></DataTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="DataGrid" BasedOn="{StaticResource PlDataGrid}"><Setter Property="Background" Value="{DynamicResource Pl.Surface}"/></Style>
    <Style x:Key="PlanRow" TargetType="DataGridRow">
      <Setter Property="AutomationProperties.Name" Value="{Binding Location}"/>
      <Setter Property="ToolTip" Value="{Binding Tip}"/>
      <Setter Property="ToolTipService.ShowDuration" Value="60000"/>
      <Style.Triggers>
        <DataTrigger Binding="{Binding Include}" Value="False"><Setter Property="Foreground" Value="{DynamicResource Pl.NA}"/></DataTrigger>
        <DataTrigger Binding="{Binding Trusted}" Value="False"><Setter Property="Background" Value="{DynamicResource Pl.Untrusted}"/></DataTrigger>
      </Style.Triggers>
    </Style>
  </Window.Resources>
  <!--PL-FRAME-HEAD-->
  <DockPanel Margin="12">
    <TextBlock x:Name="TxtReviewTitle" DockPanel.Dock="Top" FontSize="16" FontWeight="SemiBold" TextWrapping="Wrap"/>
    <TextBlock x:Name="TxtReviewHead" DockPanel.Dock="Top" TextWrapping="Wrap" Foreground="{DynamicResource Pl.Muted}" Margin="0,2,0,12"/>
    <DockPanel DockPanel.Dock="Bottom" Margin="0,12,0,0">
      <StackPanel Orientation="Horizontal" DockPanel.Dock="Right">
        <Button x:Name="BtnSelAll" ToolTip="Tick every change except the ones that start unticked for safety (lockout risk, already configured, lowering protection from a change file, unreadable, untrusted) and the ones the plan ruled out. The same set as -Include * on the command line." AutomationProperties.Name="Select all"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8B3;"/><TextBlock Text="Select all" VerticalAlignment="Center"/></StackPanel></Button>
        <Button x:Name="BtnSelNone" ToolTip="Untick every change." AutomationProperties.Name="Select none"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8E6;"/><TextBlock Text="Select none" VerticalAlignment="Center"/></StackPanel></Button>
        <Button x:Name="BtnApply" ToolTip="Apply the ticked changes. Each one is read back to verify it and recorded with its before and after values so it can be restored." AutomationProperties.Name="Apply selected" Style="{StaticResource Primary}"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8FB;"/><TextBlock Text="Apply selected" VerticalAlignment="Center"/></StackPanel></Button>
        <Button x:Name="BtnCancel" ToolTip="Close without changing anything." AutomationProperties.Name="Cancel" IsCancel="True"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE711;"/><TextBlock Text="Cancel" VerticalAlignment="Center"/></StackPanel></Button>
      </StackPanel>
      <CheckBox x:Name="ChkRestorePoint" ToolTip="Create a System Restore point before applying. It takes a moment and uses disk space, and it can roll back changes the journal cannot." Content="Create a System Restore point first" VerticalAlignment="Center" IsChecked="True"/>
    </DockPanel>
    <TextBox x:Name="TxtReviewNote" AutomationProperties.Name="What the selected change does" DockPanel.Dock="Bottom" Height="118" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" Margin="0,8,0,0"/>
    <DataGrid x:Name="GridPlan" AutomationProperties.Name="Changes to review" AutoGenerateColumns="False" CanUserAddRows="False" IsReadOnly="True" HeadersVisibility="Column" SelectionMode="Single" RowStyle="{StaticResource PlanRow}" GridLinesVisibility="Horizontal" HorizontalGridLinesBrush="{DynamicResource Pl.Line}">
      <DataGrid.Columns>
        <DataGridTemplateColumn Header="Apply" Width="48" MinWidth="48" ToolTipService.ToolTip="Ticked changes are made when you click Apply. Untick one to leave it out. A box that cannot be ticked was ruled out by the plan: the Note says why.">
          <DataGridTemplateColumn.CellTemplate>
            <DataTemplate>
              <CheckBox IsChecked="{Binding Include, Mode=OneWay}" IsEnabled="{Binding CanTick, Mode=OneWay}" HorizontalAlignment="Center" AutomationProperties.Name="Apply" AutomationProperties.HelpText="{Binding Location}" ToolTip="Tick to include this change when you click Apply. Changes the plan ruled out (see the note) cannot be ticked."/>
            </DataTemplate>
          </DataGridTemplateColumn.CellTemplate>
        </DataGridTemplateColumn>
        <DataGridTextColumn Header="Action" Binding="{Binding Action}" Width="70" MinWidth="70"/>
        <DataGridTextColumn Header="Check" Binding="{Binding CheckId}" Width="100" MinWidth="100"/>
        <DataGridTextColumn Header="Setting" Binding="{Binding Location}" Width="*" MinWidth="260"/>
        <DataGridTextColumn Header="Before" Binding="{Binding BeforeText}" Width="190" MinWidth="130"/>
        <DataGridTextColumn Header="After" Binding="{Binding AfterText}" Width="190" MinWidth="130"/>
        <DataGridTextColumn Header="Impact" Binding="{Binding Impact}" Width="60" MinWidth="60"/>
        <DataGridCheckBoxColumn Header="Needs restart" Binding="{Binding Reboot, Mode=OneWay}" Width="104" MinWidth="104" IsReadOnly="True" ElementStyle="{StaticResource PlGridCheck}" CellStyle="{StaticResource PlMarkCell}" ToolTipService.ToolTip="Read only: it reports something and cannot be clicked. A check mark means Windows must restart before this change takes full effect. Palisade never restarts the computer itself: after applying, it says when a restart is needed."/>
        <DataGridCheckBoxColumn Header="Can undo" Binding="{Binding Reversible, Mode=OneWay}" Width="84" MinWidth="84" IsReadOnly="True" ElementStyle="{StaticResource PlGridCheck}" CellStyle="{StaticResource PlMarkCell}" ToolTipService.ToolTip="Read only: it reports something and cannot be clicked. A check mark means Palisade keeps the value from before this change in its change history, so Restore on the Changes tab (or -Restore) can put it back. No mark: Palisade cannot put this one back, for example a removed Store app, an ended process or a removed file share."/>
        <DataGridTextColumn Header="Note" Binding="{Binding Note}" Width="220" MinWidth="150"/>
      </DataGrid.Columns>
    </DataGrid>
  </DockPanel>
  <!--PL-FRAME-TAIL-->
</Window>
'@

# The details window of one row: what it is, its state, and its commands (77_commands.ps1), each with the value it
# writes or the reason it cannot run. Six command slots: no check has more (checked by tests/item_harness.py). An
# inventory item with more says so, and its right-click menu has them all.
$script:PlItemXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Details and actions" Width="940" Height="740" MinWidth="700" MinHeight="480" WindowStartupLocation="CenterOwner" ShowInTaskbar="False" FontFamily="Segoe UI" FontSize="12" Background="{DynamicResource Pl.Win}" Foreground="{DynamicResource Pl.Text}">
  <Window.Resources>
    <!--PL-BASE-STYLES-->
    <Style TargetType="Button" BasedOn="{StaticResource PlButton}"><Setter Property="Padding" Value="12,6"/><Setter Property="Margin" Value="8,0,0,0"/><Setter Property="MinWidth" Value="80"/></Style>
    <Style x:Key="Icon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="Segoe Fluent Icons, Segoe MDL2 Assets"/>
      <Setter Property="FontSize" Value="14"/>
      <Setter Property="Margin" Value="0,0,6,0"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style TargetType="ToolTip" BasedOn="{StaticResource PlToolTip}">
      <Setter Property="MaxWidth" Value="520"/>
      <Setter Property="ContentTemplate">
        <Setter.Value>
          <DataTemplate><TextBlock Text="{Binding}" TextWrapping="Wrap"/></DataTemplate>
        </Setter.Value>
      </Setter>
    </Style>
  </Window.Resources>
  <!--PL-FRAME-HEAD-->
  <DockPanel Margin="12">
    <StackPanel DockPanel.Dock="Top">
      <TextBlock x:Name="TxtItemTitle" FontSize="16" FontWeight="SemiBold" TextWrapping="Wrap"/>
      <TextBlock x:Name="TxtItemSub" Foreground="{DynamicResource Pl.Muted}" TextWrapping="Wrap" Margin="0,2,0,12"/>
      <Grid Margin="0,0,0,12">
        <Grid.ColumnDefinitions><ColumnDefinition Width="Auto" MinWidth="120"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
        <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
        <TextBlock x:Name="TxtItemK1" Grid.Row="0" Grid.Column="0" Foreground="{DynamicResource Pl.Muted}" Margin="0,2,12,2"/>
        <TextBlock x:Name="TxtItemV1" Grid.Row="0" Grid.Column="1" TextWrapping="Wrap" FontWeight="SemiBold" Margin="0,2,0,2"/>
        <TextBlock x:Name="TxtItemK2" Grid.Row="1" Grid.Column="0" Foreground="{DynamicResource Pl.Muted}" Margin="0,2,12,2"/>
        <TextBlock x:Name="TxtItemV2" Grid.Row="1" Grid.Column="1" TextWrapping="Wrap" FontWeight="SemiBold" Margin="0,2,0,2"/>
        <TextBlock x:Name="TxtItemK3" Grid.Row="2" Grid.Column="0" Foreground="{DynamicResource Pl.Muted}" Margin="0,2,12,2"/>
        <TextBlock x:Name="TxtItemV3" Grid.Row="2" Grid.Column="1" TextWrapping="Wrap" FontWeight="SemiBold" Margin="0,2,0,2"/>
      </Grid>
    </StackPanel>
    <DockPanel DockPanel.Dock="Bottom" Margin="0,12,0,0">
      <StackPanel Orientation="Horizontal" DockPanel.Dock="Right">
        <Button x:Name="BtnItemCopy" ToolTip="Copy this window's text (the row, its commands and its details) to the clipboard." AutomationProperties.Name="Copy details"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8C8;"/><TextBlock Text="Copy details" VerticalAlignment="Center"/></StackPanel></Button>
        <Button x:Name="BtnItemClose" ToolTip="Close this window without changing anything." AutomationProperties.Name="Close" IsCancel="True" IsDefault="True"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE711;"/><TextBlock Text="Close" VerticalAlignment="Center"/></StackPanel></Button>
      </StackPanel>
      <TextBlock x:Name="TxtItemHint" VerticalAlignment="Center" Foreground="{DynamicResource Pl.Muted}" TextWrapping="Wrap"/>
    </DockPanel>
    <GroupBox DockPanel.Dock="Top" Header="What you can do" Margin="0,0,0,12">
      <StackPanel Margin="4">
        <DockPanel>
          <Button x:Name="BtnItemAct1" DockPanel.Dock="Left" Width="330" Margin="0,4,0,4" HorizontalContentAlignment="Left" VerticalAlignment="Top" Visibility="Collapsed" ToolTip="Runs this command. Anything that changes this PC opens a review first." AutomationProperties.Name="Command 1"><StackPanel Orientation="Horizontal"><TextBlock x:Name="TxtItemIcon1" Style="{StaticResource Icon}" Text="&#xE8FB;"/><TextBlock x:Name="TxtItemLabel1" Text="Command" VerticalAlignment="Center"/></StackPanel></Button>
          <TextBlock x:Name="TxtItemWhy1" TextWrapping="Wrap" VerticalAlignment="Center" Margin="12,0,0,0" Visibility="Collapsed"/>
        </DockPanel>
        <DockPanel>
          <Button x:Name="BtnItemAct2" DockPanel.Dock="Left" Width="330" Margin="0,4,0,4" HorizontalContentAlignment="Left" VerticalAlignment="Top" Visibility="Collapsed" ToolTip="Runs this command. Anything that changes this PC opens a review first." AutomationProperties.Name="Command 2"><StackPanel Orientation="Horizontal"><TextBlock x:Name="TxtItemIcon2" Style="{StaticResource Icon}" Text="&#xE8FB;"/><TextBlock x:Name="TxtItemLabel2" Text="Command" VerticalAlignment="Center"/></StackPanel></Button>
          <TextBlock x:Name="TxtItemWhy2" TextWrapping="Wrap" VerticalAlignment="Center" Margin="12,0,0,0" Visibility="Collapsed"/>
        </DockPanel>
        <DockPanel>
          <Button x:Name="BtnItemAct3" DockPanel.Dock="Left" Width="330" Margin="0,4,0,4" HorizontalContentAlignment="Left" VerticalAlignment="Top" Visibility="Collapsed" ToolTip="Runs this command. Anything that changes this PC opens a review first." AutomationProperties.Name="Command 3"><StackPanel Orientation="Horizontal"><TextBlock x:Name="TxtItemIcon3" Style="{StaticResource Icon}" Text="&#xE8FB;"/><TextBlock x:Name="TxtItemLabel3" Text="Command" VerticalAlignment="Center"/></StackPanel></Button>
          <TextBlock x:Name="TxtItemWhy3" TextWrapping="Wrap" VerticalAlignment="Center" Margin="12,0,0,0" Visibility="Collapsed"/>
        </DockPanel>
        <DockPanel>
          <Button x:Name="BtnItemAct4" DockPanel.Dock="Left" Width="330" Margin="0,4,0,4" HorizontalContentAlignment="Left" VerticalAlignment="Top" Visibility="Collapsed" ToolTip="Runs this command. Anything that changes this PC opens a review first." AutomationProperties.Name="Command 4"><StackPanel Orientation="Horizontal"><TextBlock x:Name="TxtItemIcon4" Style="{StaticResource Icon}" Text="&#xE8FB;"/><TextBlock x:Name="TxtItemLabel4" Text="Command" VerticalAlignment="Center"/></StackPanel></Button>
          <TextBlock x:Name="TxtItemWhy4" TextWrapping="Wrap" VerticalAlignment="Center" Margin="12,0,0,0" Visibility="Collapsed"/>
        </DockPanel>
        <DockPanel>
          <Button x:Name="BtnItemAct5" DockPanel.Dock="Left" Width="330" Margin="0,4,0,4" HorizontalContentAlignment="Left" VerticalAlignment="Top" Visibility="Collapsed" ToolTip="Runs this command. Anything that changes this PC opens a review first." AutomationProperties.Name="Command 5"><StackPanel Orientation="Horizontal"><TextBlock x:Name="TxtItemIcon5" Style="{StaticResource Icon}" Text="&#xE8FB;"/><TextBlock x:Name="TxtItemLabel5" Text="Command" VerticalAlignment="Center"/></StackPanel></Button>
          <TextBlock x:Name="TxtItemWhy5" TextWrapping="Wrap" VerticalAlignment="Center" Margin="12,0,0,0" Visibility="Collapsed"/>
        </DockPanel>
        <DockPanel>
          <Button x:Name="BtnItemAct6" DockPanel.Dock="Left" Width="330" Margin="0,4,0,4" HorizontalContentAlignment="Left" VerticalAlignment="Top" Visibility="Collapsed" ToolTip="Runs this command. Anything that changes this PC opens a review first." AutomationProperties.Name="Command 6"><StackPanel Orientation="Horizontal"><TextBlock x:Name="TxtItemIcon6" Style="{StaticResource Icon}" Text="&#xE8FB;"/><TextBlock x:Name="TxtItemLabel6" Text="Command" VerticalAlignment="Center"/></StackPanel></Button>
          <TextBlock x:Name="TxtItemWhy6" TextWrapping="Wrap" VerticalAlignment="Center" Margin="12,0,0,0" Visibility="Collapsed"/>
        </DockPanel>
      </StackPanel>
    </GroupBox>
    <TextBox x:Name="TxtItemDetail" AutomationProperties.Name="Details of this row" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" MinHeight="90"/>
  </DockPanel>
  <!--PL-FRAME-TAIL-->
</Window>
'@

# The About window: what this copy is, where its data is, the everyday command lines and the notices, as text
# that can be selected and copied (Get-PlAboutText in 70_report.ps1; -About prints the same facts).
$script:PlAboutXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="About Palisade" Width="900" Height="660" MinWidth="560" MinHeight="380" WindowStartupLocation="CenterOwner" ShowInTaskbar="False" FontFamily="Segoe UI" FontSize="12" Background="{DynamicResource Pl.Win}" Foreground="{DynamicResource Pl.Text}">
  <Window.Resources>
    <!--PL-BASE-STYLES-->
    <Style TargetType="Button" BasedOn="{StaticResource PlButton}"><Setter Property="Padding" Value="12,6"/><Setter Property="Margin" Value="8,0,0,0"/><Setter Property="MinWidth" Value="80"/></Style>
    <Style x:Key="Icon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="Segoe Fluent Icons, Segoe MDL2 Assets"/>
      <Setter Property="FontSize" Value="14"/>
      <Setter Property="Margin" Value="0,0,6,0"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style TargetType="ToolTip" BasedOn="{StaticResource PlToolTip}">
      <Setter Property="MaxWidth" Value="520"/>
      <Setter Property="ContentTemplate">
        <Setter.Value>
          <DataTemplate><TextBlock Text="{Binding}" TextWrapping="Wrap"/></DataTemplate>
        </Setter.Value>
      </Setter>
    </Style>
  </Window.Resources>
  <!--PL-FRAME-HEAD-->
  <DockPanel Margin="12">
    <DockPanel DockPanel.Dock="Top" Margin="0,0,0,12">
      <Path x:Name="ImgLogo" DockPanel.Dock="Left" Width="44" Height="52" Margin="0,0,12,0" Stretch="Uniform" VerticalAlignment="Center" Fill="{DynamicResource Pl.Mark}"/>
      <StackPanel VerticalAlignment="Center">
        <TextBlock Text="PALISADE" Foreground="{DynamicResource Pl.Mark}" FontSize="20" FontWeight="Bold"/>
        <TextBlock x:Name="TxtAboutSub" Foreground="{DynamicResource Pl.Muted}" TextWrapping="Wrap"/>
        <TextBlock x:Name="TxtAboutCopyright" FontWeight="Bold" Margin="0,6,0,0" TextWrapping="Wrap"/>
        <TextBlock x:Name="TxtAboutLicense" Foreground="{DynamicResource Pl.Muted}" TextWrapping="Wrap"/>
        <TextBlock x:Name="TxtAboutFeedback" Margin="0,6,0,0" TextWrapping="Wrap"/>
      </StackPanel>
    </DockPanel>
    <DockPanel DockPanel.Dock="Bottom" Margin="0,12,0,0">
      <StackPanel Orientation="Horizontal" DockPanel.Dock="Right">
        <Button x:Name="BtnAboutCopy" ToolTip="Copy this text to the clipboard, for a bug report. It names no computer and no user, apart from what the paths hold." AutomationProperties.Name="Copy"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8C8;"/><TextBlock Text="Copy" VerticalAlignment="Center"/></StackPanel></Button>
        <Button x:Name="BtnAboutClose" ToolTip="Close this window. Nothing here changes anything." AutomationProperties.Name="Close" IsCancel="True" IsDefault="True"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE711;"/><TextBlock Text="Close" VerticalAlignment="Center"/></StackPanel></Button>
      </StackPanel>
      <TextBlock x:Name="TxtAboutHint" VerticalAlignment="Center" Foreground="{DynamicResource Pl.Muted}" TextWrapping="Wrap" Text="The text can be selected. Compare SHA-256 with the hash published with a release to know this file is the released one."/>
    </DockPanel>
    <TextBox x:Name="TxtAbout" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" AutomationProperties.Name="About Palisade"/>
  </DockPanel>
  <!--PL-FRAME-TAIL-->
</Window>
'@

# The Export report window: the full report or the parts ticked (each check category and each part of the
# inventory, with how many rows the last scan holds of it), and the formats. Export-PlReport writes it; the
# command line has the same choices (-ReportSection and -ReportFormat).
$script:PlReportXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Export report" Width="820" Height="700" MinWidth="600" MinHeight="480" WindowStartupLocation="CenterOwner" ShowInTaskbar="False" FontFamily="Segoe UI" FontSize="12" Background="{DynamicResource Pl.Win}" Foreground="{DynamicResource Pl.Text}">
  <Window.Resources>
    <!--PL-BASE-STYLES-->
    <Style TargetType="Button" BasedOn="{StaticResource PlButton}"><Setter Property="Padding" Value="12,6"/><Setter Property="Margin" Value="8,0,0,0"/><Setter Property="MinWidth" Value="80"/></Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="{DynamicResource Pl.PrimaryBg}"/>
      <Setter Property="Foreground" Value="{DynamicResource Pl.PrimaryFg}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.PrimaryBorder}"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
    </Style>
    <Style x:Key="Icon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="Segoe Fluent Icons, Segoe MDL2 Assets"/>
      <Setter Property="FontSize" Value="14"/>
      <Setter Property="Margin" Value="0,0,6,0"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style TargetType="ToolTip" BasedOn="{StaticResource PlToolTip}">
      <Setter Property="MaxWidth" Value="520"/>
      <Setter Property="ContentTemplate">
        <Setter.Value>
          <DataTemplate><TextBlock Text="{Binding}" TextWrapping="Wrap"/></DataTemplate>
        </Setter.Value>
      </Setter>
    </Style>
  </Window.Resources>
  <!--PL-FRAME-HEAD-->
  <DockPanel Margin="12">
    <StackPanel DockPanel.Dock="Top" Margin="0,0,0,12">
      <TextBlock Text="Export report" FontSize="16" FontWeight="SemiBold"/>
      <TextBlock x:Name="TxtReportSub" Foreground="{DynamicResource Pl.Muted}" TextWrapping="Wrap" Margin="0,2,0,0"/>
    </StackPanel>
    <DockPanel DockPanel.Dock="Bottom" Margin="0,12,0,0">
      <StackPanel Orientation="Horizontal" DockPanel.Dock="Right">
        <Button x:Name="BtnReportSave" IsDefault="True" Style="{StaticResource Primary}" ToolTip="Choose where to save the report, then write it in the formats ticked. Read-only: nothing on this PC changes." AutomationProperties.Name="Save report"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE74E;"/><TextBlock Text="Save..." VerticalAlignment="Center"/></StackPanel></Button>
        <Button x:Name="BtnReportCancel" IsCancel="True" ToolTip="Close this window without writing a report." AutomationProperties.Name="Cancel"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE711;"/><TextBlock Text="Cancel" VerticalAlignment="Center"/></StackPanel></Button>
      </StackPanel>
      <TextBlock x:Name="TxtReportHint" VerticalAlignment="Center" Foreground="{DynamicResource Pl.Muted}" TextWrapping="Wrap"/>
    </DockPanel>
    <GroupBox DockPanel.Dock="Bottom" Header="Formats" Margin="0,12,0,0">
      <StackPanel Margin="4">
        <WrapPanel>
          <CheckBox x:Name="ChkReportHtml" Content="HTML" Margin="0,2,16,2" ToolTip="A page to read in a browser, with the details of each finding." AutomationProperties.Name="HTML"/>
          <CheckBox x:Name="ChkReportMd" Content="Markdown" Margin="0,2,16,2" ToolTip="Tables for a wiki, a ticket or a pull request." AutomationProperties.Name="Markdown"/>
          <CheckBox x:Name="ChkReportTxt" Content="Text" Margin="0,2,16,2" ToolTip="Plain text, for an e-mail or a ticket." AutomationProperties.Name="Text"/>
          <CheckBox x:Name="ChkReportCsv" Content="CSV" Margin="0,2,16,2" ToolTip="For a spreadsheet: the checks, the inventory and the audit policy each in a file of their own." AutomationProperties.Name="CSV"/>
          <CheckBox x:Name="ChkReportJson" Content="JSON" Margin="0,2,16,2" ToolTip="Everything the scan read, for a script or another tool." AutomationProperties.Name="JSON"/>
        </WrapPanel>
        <CheckBox x:Name="ChkReportOpen" Content="Open the report when it is written" Margin="0,4,0,2" ToolTip="Opens the HTML report in the browser, or the text report, or else the folder with the files." AutomationProperties.Name="Open the report when it is written"/>
      </StackPanel>
    </GroupBox>
    <GroupBox Header="What the report holds">
      <DockPanel Margin="4">
        <DockPanel DockPanel.Dock="Top" Margin="0,0,0,8">
          <StackPanel Orientation="Horizontal" DockPanel.Dock="Right">
            <Button x:Name="BtnReportAll" ToolTip="Tick every part." AutomationProperties.Name="Tick all parts"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8B3;"/><TextBlock Text="Tick all" VerticalAlignment="Center"/></StackPanel></Button>
            <Button x:Name="BtnReportNone" ToolTip="Untick every part." AutomationProperties.Name="Untick all parts"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8E6;"/><TextBlock Text="Untick all" VerticalAlignment="Center"/></StackPanel></Button>
          </StackPanel>
          <CheckBox x:Name="ChkReportFull" Content="Full report: every check, the inventory and the audit policy" VerticalAlignment="Center" ToolTip="Untick to choose the parts below. A report of some parts holds their checks and the score of those checks, and lists each part of the inventory item by item." AutomationProperties.Name="Full report"/>
        </DockPanel>
        <Grid x:Name="GrdReportParts">
          <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
          <DockPanel Grid.Column="0" Margin="0,0,12,0">
            <TextBlock DockPanel.Dock="Top" Text="Security settings (check categories)" FontWeight="SemiBold" Margin="0,0,0,4"/>
            <ScrollViewer VerticalScrollBarVisibility="Auto"><StackPanel x:Name="PnlReportChecks"/></ScrollViewer>
          </DockPanel>
          <DockPanel Grid.Column="1">
            <TextBlock DockPanel.Dock="Top" Text="Running and persistence" FontWeight="SemiBold" Margin="0,0,0,4"/>
            <ScrollViewer VerticalScrollBarVisibility="Auto"><StackPanel x:Name="PnlReportInv"/></ScrollViewer>
          </DockPanel>
        </Grid>
      </DockPanel>
    </GroupBox>
  </DockPanel>
  <!--PL-FRAME-TAIL-->
</Window>
'@

function Test-PlBasicDisplay {
    <#
    .SYNOPSIS
        Returns $true when a display adapter of this PC runs on the Basic Display driver of Windows: there is no
        driver for it, as in many virtual machines.
    .DESCRIPTION
        Windows lists the devices of a driver under Services\<driver>\Enum, as values 0, 1 and so on. Every PC has the
        placeholder ROOT\BasicDisplay there; an adapter has an id of its own (PCI\...).
    #>
    foreach ($v in @(Get-PlRegValues -Path 'HKLM\SYSTEM\CurrentControlSet\Services\BasicDisplay\Enum')) {
        if ([string]$v.Name -match '^\d+$' -and [string]$v.Data -and [string]$v.Data -notmatch '(?i)^ROOT\\') { return $true }
    }
    return $false
}

function Initialize-PlWpf {
    <#
    .SYNOPSIS
        Loads the WPF assemblies the GUI needs, and has WPF draw in software where the graphics driver shows nothing.
    .DESCRIPTION
        With only the Basic Display driver, every WPF window stayed white on Windows 11 26H2, those of other programs
        too, until it was drawn in software (1.34.0). The processor does the drawing either way there.
    #>
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
    if (Test-PlBasicDisplay) { [System.Windows.Media.RenderOptions]::ProcessRenderMode = [System.Windows.Interop.RenderMode]::SoftwareOnly }
}

function Limit-PlWindowSize {
    <#
    .SYNOPSIS
        Makes a window that is not shown yet no larger than the screen, and lets it be made that small.
    .DESCRIPTION
        A window larger than the screen opens centred, with its title bar above the top edge: it could then be
        neither moved nor closed with the mouse. A small screen, a remote session in a window and a large scale
        all lead there (1.34.0).
    .PARAMETER Window
        The window.
    .PARAMETER Width
        Width of the screen without the taskbar, in the units of WPF.
    .PARAMETER Height
        Its height.
    #>
    param($Window, [double]$Width, [double]$Height)
    if ($Width -lt 200 -or $Height -lt 200) { return }
    if ($Window.MinWidth -gt $Width) { $Window.MinWidth = $Width }
    if ($Window.MinHeight -gt $Height) { $Window.MinHeight = $Height }
    if ($Window.Width -gt $Width) { $Window.Width = $Width }
    if ($Window.Height -gt $Height) { $Window.Height = $Height }
}

function New-PlWindow {
    <#
    .SYNOPSIS
        Creates a WPF window from XAML in the theme of this session and returns it with its named controls.
    .DESCRIPTION
        The window definition gets the base styles of the theme (Palisade's own templates, or the Windows controls
        for the Classic theme and high contrast) and, with the own templates, the title bar frame. The named
        colours are then put into the window's resources.
    .PARAMETER Xaml
        XAML text of the window, with the three markers of Get-PlWindowXaml.
    .PARAMETER Dialog
        The window is a dialog: its content fades in when it opens, where motion is allowed.
    #>
    param([string]$Xaml, [switch]$Dialog)
    if (-not $script:PlTheme) { Initialize-PlTheme -Requested $script:PlThemeRequested }
    $own = ((Get-PlThemeVariant -Theme $script:PlTheme) -eq 'Own')
    $xml = [xml](Get-PlWindowXaml -Xaml $Xaml -Own $own)
    $reader = New-Object System.Xml.XmlNodeReader($xml)
    $win = [System.Windows.Markup.XamlReader]::Load($reader)
    $work = [System.Windows.SystemParameters]::WorkArea
    Limit-PlWindowSize -Window $win -Width $work.Width -Height $work.Height
    $controls = (New-PlMap)
    foreach ($m in [regex]::Matches($Xaml, 'x:Name="([^"]+)"')) { $controls[$m.Groups[1].Value] = $win.FindName($m.Groups[1].Value) }
    if ($own) { Connect-PlChrome -Window $win }
    Set-PlWindowTheme -Window $win -Theme $script:PlTheme
    Set-PlWindowLogo -Window $win
    if ($Dialog) { $win.Add_Loaded({ Start-PlEntrance -Element $this.Content -Ms 120 -Scale 0.98 }) }
    return @{ Window = $win; C = $controls }
}

function Show-PlMessage {
    <#
    .SYNOPSIS
        Shows a message box owned by the main window.
    .PARAMETER Text
        Message text.
    .PARAMETER Title
        Window title.
    .PARAMETER Buttons
        Message box button set name, for example YesNo.
    .PARAMETER Icon
        Message box icon name.
    .PARAMETER Default
        The button Enter presses, for example No; the first button when empty. A question whose Yes lowers
        protection or loses work names No, so that Enter pressed once too often changes nothing.
    #>
    param([string]$Text, [string]$Title = 'Palisade', [string]$Buttons = 'OK', [string]$Icon = 'Information', [string]$Default = '')
    # Messages quote names and paths read from the system or from a file: nothing in them stays hidden.
    $Text = ConvertTo-PlVisibleText -Text $Text -KeepLines
    $owner = $null
    if ($null -ne $script:Ui -and $null -ne $script:Ui.Window -and $script:Ui.Window.IsLoaded) { $owner = $script:Ui.Window }
    $b = [System.Windows.MessageBoxButton]$Buttons
    $i = [System.Windows.MessageBoxImage]$Icon
    $d = [System.Windows.MessageBoxResult]::None
    if ($Default) { $d = [System.Windows.MessageBoxResult]$Default }
    Add-PlBoxOpen 1
    try {
        if ($null -ne $owner) { return [System.Windows.MessageBox]::Show($owner, $Text, $Title, $b, $i, $d) }
        return [System.Windows.MessageBox]::Show($Text, $Title, $b, $i, $d)
    }
    finally { Add-PlBoxOpen -1 }
}

function Add-PlBoxOpen {
    <#
    .SYNOPSIS
        Counts the message boxes, file dialogs and button actions that are open now.
    .DESCRIPTION
        The timer of the window goes on while a box is open. It opened a review on top of a question then: the review
        could be applied, and "Close anyway?", asked before that and answered after it, ended Palisade in the middle
        of the changes. Invoke-PlUiTick opens no review while the count is above zero (1.34.0).
    .PARAMETER By
        1 when one opens, -1 when it is closed.
    #>
    param([int]$By)
    if ($null -ne $script:Ui) { $script:Ui.BoxOpen = [Math]::Max(0, [int]$script:Ui.BoxOpen + $By) }
}

function Show-PlError {
    <#
    .SYNOPSIS
        Logs an error and shows it in a message box.
    .PARAMETER ErrorRecord
        The error to show.
    #>
    param($ErrorRecord)
    $msg = [string]$ErrorRecord
    try { $msg = $ErrorRecord.Exception.Message + "`r`n`r`n" + $ErrorRecord.InvocationInfo.PositionMessage } catch { }
    Write-PlLog ('UI error: ' + $msg) 'Error'
    [void](Show-PlMessage -Text $msg -Title 'Palisade error' -Icon 'Error')
}

function Protect-PlCopiedRow {
    <#
    .SYNOPSIS
        Makes the cells of a row that Ctrl+C copies safe to paste into a spreadsheet (ConvertTo-PlCsvCell), with
        spaces for tabs and line breaks, which would split a value over cells and rows, each read as a formula again.
    .PARAMETER EventArgs
        The DataGridRowClipboardEventArgs of the row.
    #>
    param($EventArgs)
    $cells = $EventArgs.ClipboardRowContent
    for ($i = 0; $i -lt $cells.Count; $i++) {
        if ($cells[$i].Content -isnot [string]) { continue }
        $safe = [regex]::Replace([string](ConvertTo-PlCsvCell -Value $cells[$i].Content), '[\r\n\v\f\u0085\u2028\u2029]+', ' ').Replace("`t", '    ')
        if ($safe -cne $cells[$i].Content) { $cells[$i] = [System.Windows.Controls.DataGridClipboardCellContent]::new($cells[$i].Item, $cells[$i].Column, $safe) }
    }
}

function Set-PlClipboard {
    <#
    .SYNOPSIS
        Puts a text on the clipboard. The one place that does, so every Copy button reports the same way and a
        test can look at what was copied without touching the clipboard of whoever runs it.
    .PARAMETER Text
        The text.
    #>
    param([string]$Text)
    [System.Windows.Clipboard]::SetText($Text)
}

function Invoke-PlUiAction {
    <#
    .SYNOPSIS
        Runs a button's action by control name, catching every exception so none reaches WPF.
    .DESCRIPTION
        Single entry point for every button: dispatch by control name, never let an exception reach WPF.
    .PARAMETER Name
        Name of the control that was clicked.
    .PARAMETER EventArgs
        The WPF event arguments.
    #>
    param([string]$Name, $EventArgs)
    # Counted as open until it ends: many actions open a file dialog of Windows.
    Add-PlBoxOpen 1
    try {
        $a = $script:Ui.Actions[$Name]
        if ($null -ne $a) { & $a $EventArgs }
    }
    catch { Show-PlError $_ }
    finally { Add-PlBoxOpen -1 }
}

function Set-PlBusy {
    <#
    .SYNOPSIS
        Marks the GUI busy or idle, updating the status text and the progress bar.
    .PARAMETER Busy
        True while a task runs.
    .PARAMETER Text
        Status text to show.
    #>
    param([bool]$Busy, [string]$Text = '')
    $script:Ui.Busy = $Busy
    $c = $script:Ui.C
    $names = @('BtnScan', 'BtnProfilePreview', 'BtnProfileOpen', 'BtnHarden', 'BtnDefault', 'BtnRecheck', 'BtnInvAction', 'BtnRestore', 'BtnReplay', 'BtnSnapSave', 'BtnSnapCompare', 'BtnTickReview')
    # A button that is switched off loses the keyboard, and Tab then started at the top of the window again after every
    # task. It gets the keyboard back, unless the person has moved on (1.34.0).
    $on = [System.Windows.Input.Keyboard]::FocusedElement
    if ($Busy -and $on -is [System.Windows.Controls.Button] -and $names -contains [string]$on.Name) { $script:Ui.FocusBack = [string]$on.Name }
    foreach ($n in $names) { $c[$n].IsEnabled = -not $Busy }
    if (-not $Busy -and $script:Ui.FocusBack) {
        if ($null -eq $on -or $on -is [System.Windows.Window]) { [void]$c[[string]$script:Ui.FocusBack].Focus() }
        $script:Ui.FocusBack = ''
    }
    if ($Text) { $c.TxtStatus.Text = $Text }
    if (-not $Busy) { Set-PlProgress -Bar $c.Prog -Value 0 }
}

function Get-PlWorkerRunspace {
    <#
    .SYNOPSIS
        Returns the background runspace, creating it once with the engine loaded.
    .DESCRIPTION
        One background runspace for the GUI session: the engine is parsed into it once, not per task. Each
        task still starts from fresh engine state (Initialize-PlState resets every cache).
    #>
    $rs = $script:Ui.WorkerRs
    if ($null -ne $rs) {
        if ($rs.RunspaceStateInfo.State -eq [System.Management.Automation.Runspaces.RunspaceState]::Opened -and
            $rs.RunspaceAvailability -eq [System.Management.Automation.Runspaces.RunspaceAvailability]::Available) { return $rs }
        try { $rs.Dispose() } catch { }
    }
    $rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
    $rs.Open()
    $script:Ui.WorkerRs = $rs
    return $rs
}

function Reset-PlWorkerRunspace {
    <#
    .SYNOPSIS
        Disposes the background runspace so the next task starts a fresh one.
    #>
    if ($null -ne $script:Ui.WorkerRs) { try { $script:Ui.WorkerRs.Dispose() } catch { } }
    $script:Ui.WorkerRs = $null
}

function Stop-PlWorkerForClose {
    <#
    .SYNOPSIS
        Ends the background task when the window closes, without waiting for it.
    .DESCRIPTION
        PowerShell.Stop() returns when the pipeline has ended, and a pipeline that waits for a program of Windows
        ends when that program does: closing the window during such a step of a scan froze it. Measured with a tool
        that ran 9 s: 9.1 s with Stop() in Windows PowerShell 5.1 and 7.5 s in PowerShell 7, 0.6 s with BeginStop
        (1.35.0, R-517). A task that gets the message at once is still waited for, up to half a second, and its
        runspace is disposed; any other is closed in the background, or ends with the process. Only tasks that
        read come here: one that applies changes keeps the window open (Confirm-PlWindowClose).
    #>
    $done = $true
    if ($null -ne $script:Ui.Job) {
        try { $done = $script:Ui.Job.PS.BeginStop($null, $null).AsyncWaitHandle.WaitOne(500) } catch { $done = $true }
    }
    if ($done) { Reset-PlWorkerRunspace; return }
    try { $script:Ui.WorkerRs.CloseAsync() } catch { }
    $script:Ui.WorkerRs = $null
}

# The tasks the Stop button can end part-way (Invoke-PlWorkerJob asks Test-PlStopRequested): they only read.
$script:PlStoppableJobs = @('Scan', 'Recheck')

function Start-PlJob {
    <#
    .SYNOPSIS
        Starts a GUI task in the background runspace, refusing when another task is still running.
    .PARAMETER Job
        Name of the task.
    .PARAMETER JobArgs
        Arguments of the task.
    .PARAMETER Status
        Status text shown while the task runs.
    #>
    param([string]$Job, [hashtable]$JobArgs, [string]$Status = '')
    if ($script:Ui.Busy) { [void](Show-PlMessage 'Another task is still running. Wait for it to finish.'); return }
    if (-not $script:PlSelfSource) { throw 'Palisade must be started from its .ps1 file (the script source is needed for background tasks).' }
    $ps = [System.Management.Automation.PowerShell]::Create()
    $rs = Get-PlWorkerRunspace
    $ps.Runspace = $rs
    $boot = @'
param($PlSelfSource, $PlShared, $PlSync, $PlJob, $PlArgs)
$ErrorActionPreference = 'Stop'
if (-not (Get-Command -Name 'Invoke-PlWorkerJob' -CommandType Function -ErrorAction SilentlyContinue)) { . ([scriptblock]::Create($PlSelfSource)) -EngineOnly }
Initialize-PlState -Shared $PlShared -Sync $PlSync
try { Invoke-PlWorkerJob -Job $PlJob -JobArgs $PlArgs }
catch { Send-PlMessage -Type 'Error' -Data ($PlJob + ' failed: ' + $_.Exception.Message + ' ' + $_.InvocationInfo.PositionMessage) }
'@
    # useLocalScope = $false: the engine functions stay defined in the runspace for the next task.
    [void]$ps.AddScript($boot, $false).AddArgument($script:PlSelfSource).AddArgument((Get-PlSharedState)).AddArgument($script:Ui.Sync).AddArgument($Job).AddArgument($JobArgs)
    $script:Ui.Sync['Cancel'] = $false
    $script:Ui.Sync['StopApply'] = $false
    $handle = $ps.BeginInvoke()
    $script:Ui.Job = @{ Name = $Job; PS = $ps; Handle = $handle; Runspace = $rs; Started = Get-Date }
    # Only reads can be stopped part-way: a batch of changes stopped half-way would be half-applied.
    $stop = $script:Ui.C.BtnStop
    $stop.IsEnabled = $true
    if ($script:PlStoppableJobs -contains $Job) { $stop.Visibility = 'Visible' } else { $stop.Visibility = 'Collapsed' }
    if (-not $Status) { $Status = 'Working...' }
    Set-PlBusy -Busy $true -Text $Status
}

function Complete-PlJob {
    <#
    .SYNOPSIS
        Collects a finished task's output and errors and marks the GUI idle.
    #>
    $j = $script:Ui.Job
    if ($null -eq $j) { return }
    $broken = $false
    try { [void]$j.PS.EndInvoke($j.Handle) } catch { $broken = $true; Write-PlLog ('Background task ended with an error: ' + $_.Exception.Message) 'Error' }
    foreach ($e in @($j.PS.Streams.Error)) { $broken = $true; Write-PlLog ('Background task error: ' + $e) 'Error' }
    try { $j.PS.Dispose() } catch { }
    $script:Ui.C.BtnStop.Visibility = 'Collapsed'
    # A task that died outside its own error handling may have left the runspace half-initialized.
    if ($broken) { Reset-PlWorkerRunspace }
    # Ended without a word: neither ScanDone, Stopped nor Error came, so the rows are those of a part of a scan.
    if ($broken -and [string]$j.Name -eq 'Scan' -and $script:Ui.ScanOpen) { Restore-PlScanView }
    $script:Ui.Job = $null
    $text = ('Ready. Last task: {0} ({1:N0}s)' -f $j.Name, ((Get-Date) - $j.Started).TotalSeconds)
    # A task that ended outside its own error handling showed no message of its own: do not let it read as done.
    if ($broken) { $text = ('{0} ended with an error and did not finish. The Log tab has the reason.' -f $j.Name) }
    elseif ($script:Ui.QuickNote -and $script:Ui.PendingJobs.Count -eq 0 -and $null -eq $script:Ui.PendingPlan) {
        # What a change from one row did stays readable: the re-check that follows would otherwise replace it.
        $text = [string]$script:Ui.QuickNote
        $script:Ui.QuickNote = ''
    }
    Set-PlBusy -Busy $false -Text $text
}

function Invoke-PlUiTick {
    <#
    .SYNOPSIS
        Timer callback: drains queued engine messages and finishes completed tasks.
    #>
    # A message box opened while handling a message pumps the dispatcher; do not re-enter.
    if ($script:Ui.InTick) { return }
    $script:Ui.InTick = $true
    try {
        $q = $script:Ui.Sync['Queue']
        $msg = $null
        $n = 0
        # The window draws and takes input between two ticks, so a tick with much to do leaves the rest to the next.
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        while ($n -lt 400 -and $sw.ElapsedMilliseconds -lt 60 -and $q.TryDequeue([ref]$msg)) {
            $n++
            try { Invoke-PlUiMessage -Message $msg } catch { Write-PlLog ('UI message error (' + $msg.Type + '): ' + $_.Exception.Message) 'Error' }
        }
        Update-PlLogView
        if ($null -ne $script:Ui.Job -and $script:Ui.Job.Handle.IsCompleted -and $q.IsEmpty) { Complete-PlJob }
        if ($script:Ui.CloseWhenDone -and $null -eq $script:Ui.Job) { $script:Ui.Window.Close(); return }
        # A details window is modal: a review opened over it would be owned by a window that cannot take input.
        if (-not $script:Ui.Busy -and -not $script:Ui.ItemOpen) {
            # The same holds for About, Export report, a message and a file dialog: the review waits until they are closed.
            if ($null -ne $script:Ui.PendingPlan -and ($script:Ui.AboutOpen -or $script:Ui.ReportOpen -or [int]$script:Ui.BoxOpen -gt 0)) { }
            elseif ($null -ne $script:Ui.PendingPlan) {
                $p = $script:Ui.PendingPlan
                $script:Ui.PendingPlan = $null
                $script:Ui.Timer.Stop()
                try { Show-PlReview -Plan $p } finally { $script:Ui.Timer.Start() }
            }
            elseif ($script:Ui.PendingJobs.Count -gt 0) {
                $next = $script:Ui.PendingJobs[0]
                $script:Ui.PendingJobs.RemoveAt(0)
                Start-PlJob -Job $next.Job -JobArgs $next.Args -Status $next.Status
            }
        }
    }
    catch { Write-PlLog ('UI timer error: ' + $_.Exception.Message) 'Error' }
    finally { $script:Ui.InTick = $false }
}

function Add-PlLogLine {
    <#
    .SYNOPSIS
        Buffers a log line for the log view.
    .DESCRIPTION
        Buffered: Update-PlLogView writes the buffer to the log box once per UI tick, so a burst of log
        lines (a 300-item apply) costs one text layout instead of one per line.
    .PARAMETER Line
        One log line.
    #>
    param([string]$Line)
    [void]$script:Ui.LogBuffer.Append($Line).Append("`r`n")
}

function Update-PlLogView {
    <#
    .SYNOPSIS
        Writes buffered log lines to the log view once per tick and trims old lines.
    #>
    $buf = $script:Ui.LogBuffer
    if ($buf.Length -eq 0) { return }
    $text = $buf.ToString()
    [void]$buf.Clear()
    $tb = $script:Ui.C.TxtLog
    # Counted here: TextBox.LineCount is -1 while the Log tab is not shown, so it cannot bound the text.
    $script:Ui.LogLines += ($text.Length - $text.Replace("`n", '').Length)
    if ($script:Ui.LogLines -gt 6000) {
        $keep = @(($tb.Text + $text).TrimEnd() -split "`r`n" | Select-Object -Last 4000)
        $tb.Text = ($keep -join "`r`n") + "`r`n"
        $script:Ui.LogLines = $keep.Count
    }
    else { $tb.AppendText($text) }
    $tb.ScrollToEnd()
}

function Invoke-PlUiMessage {
    <#
    .SYNOPSIS
        Handles one message from the engine (log, progress, scan done, apply done and others).
    .PARAMETER Message
        The message: Type and Data.
    #>
    param($Message)
    $c = $script:Ui.C
    $d = $Message.Data
    switch ([string]$Message.Type) {
        'Log' {
            Add-PlLogLine -Line ([string]$d)
            if ([string]$d -match '\[(WARN|ERROR|CHANGE)\]') { $c.TxtStatus.Text = [string]$d }
        }
        'Progress' {
            $done = Get-PlField $d 'Done'; $total = Get-PlField $d 'Total'
            if ($null -ne $done -and [int]$total -gt 0) { Set-PlProgress -Bar $c.Prog -Value ([Math]::Min(100, 100.0 * [int]$done / [int]$total)) }
            $t = [string](Get-PlField $d 'Text' '')
            if ($t) { $c.TxtStatus.Text = $t }
        }
        'CheckResult' { Set-PlRowSwitch -Row $d; $script:Ui.Results.Add($d) }
        'Inventory' {
            Set-PlInventoryView -Items @($d)
            $script:Ui.InvShown = $true
        }
        'InventoryPart' {
            # A re-check read some parts of the inventory again: replace those parts, keep the rest.
            $parts = @($d.Collectors)
            $merged = @(@(@($script:Ui.Inventory) | Where-Object { $null -ne $_ -and $parts -notcontains [string]$_.Collector }) + @($d.Items))
            Set-PlInventoryView -Items $merged
            # The scan record takes the new parts only when that scan had an inventory: one that skipped it stays
            # without, so an exported report does not mix in what an earlier scan saw.
            if ($null -ne $script:Ui.LastScan -and $null -ne $script:Ui.LastScan.Inventory) {
                $script:Ui.LastScan.Inventory = $merged
                # What could not be read goes with its part: a part read well now is no longer named in a report.
                $errs = Get-PlField $script:Ui.LastScan 'InventoryErrors'
                $new = Get-PlField $d 'InventoryErrors'
                if ($null -ne $errs) { foreach ($k in $parts) { if ($null -ne $new -and $new.ContainsKey($k)) { $errs[$k] = $new[$k] } else { [void]$errs.Remove($k) } } }
            }
        }
        'ScanDone' { Complete-PlScanView -Scan $d }
        'Rechecked' { Update-PlResults -Results @($d) }
        'Stopped' {
            # A scan stopped part-way: the last complete scan is shown again, or nothing when there was none.
            if ([string]$d.Job -eq 'Scan') { Restore-PlScanView }
            # The note is what the status bar says when the task is done (Complete-PlJob).
            $script:Ui.QuickNote = [string]$d.Text
            $c.TxtStatus.Text = [string]$d.Text
        }
        'PlanReady' { $script:Ui.PendingPlan = $d }
        'ApplyResult' { $c.TxtStatus.Text = ('{0}: {1}' -f $d.Status, $d.Location) }
        'ApplyDone' { Complete-PlApplyView -Data $d }
        'SnapshotSaved' {
            $msg = ('Reference snapshot saved: {0} ({1} settings).' -f $d.Path, $d.Count)
            if (-not $d.Elevated) { $msg += ' It was taken without elevation, so admin-only areas are missing.' }
            if (@($d.Unread).Count -gt 0) { $msg += (' Not read: {0}. A comparison with this snapshot leaves these areas out; the log has the reasons.' -f (@($d.Unread) -join ', ')) }
            Write-PlLog $msg
            [void](Show-PlMessage -Text $msg -Title 'Reference snapshot')
        }
        'DriftReady' { Set-PlDriftView -Rows @($d.Rows) -Summary ([string]$d.Summary) }
        'Error' {
            Add-PlLogLine -Line ('ERROR ' + [string]$d)
            Update-PlLogView
            # A scan that failed is no scan: the rows it had read would otherwise take the place of the last
            # complete one, in the window and in an exported report, at the next re-check.
            if ($null -ne $script:Ui.Job -and [string]$script:Ui.Job.Name -eq 'Scan') {
                Restore-PlScanView
                $script:Ui.QuickNote = 'The scan failed and did not finish. The Log tab has the reason.'
            }
            [void](Show-PlMessage -Text ([string]$d) -Title 'Palisade task failed' -Icon 'Error')
        }
    }
}

#region ---- Views
function Update-PlHostText {
    <#
    .SYNOPSIS
        Shows the computer name, Windows version and elevation state in the header.
    #>
    $os = Get-PlOsInfo
    $mode = 'Elevated'
    if (-not $script:Pl.IsAdmin) { $mode = 'NOT elevated - read-only preview mode' }
    $user = $os.CurrentUser
    if ($script:Pl.TargetUserSid) { $user += ' (per-user settings: console user ' + $os.ConsoleUser + ')' }
    $script:Ui.C.TxtHost.Text = ('{0} | {1} {2} build {3}.{4} ({5}) | {6} | {7} | PowerShell {8} {9}' -f $os.ComputerName, $os.Caption, $os.DisplayVersion, $os.Build, $os.Ubr, $os.Family, $user, $mode, $os.PSVersion, $os.PSEdition)
    if (-not $script:Pl.IsAdmin) { $script:Ui.C.BtnElevate.Visibility = [System.Windows.Visibility]::Visible }
}

function Get-PlSearchText {
    <#
    .SYNOPSIS
        Returns an item's cached search text, building it on first use.
    .DESCRIPTION
        Search text built once per item and kept on it, so typing in a filter box does not rebuild it per
        keystroke.
    .PARAMETER Item
        The grid row.
    .PARAMETER Fields
        Names of the properties that make up the search text.
    #>
    param($Item, [string[]]$Fields)
    $p = $Item.PSObject.Properties['PlSearchText']
    if ($null -ne $p) { return [string]$p.Value }
    # foreach and a direct note property: the first search after a scan builds this for every item on the UI thread.
    $parts = foreach ($f in $Fields) { [string]$Item.$f }
    $t = $parts -join ' '
    $Item.PSObject.Properties.Add((New-Object System.Management.Automation.PSNoteProperty('PlSearchText', $t)))
    return $t
}

$script:PlCheckSearchFields = @('Id', 'Title', 'Current', 'Attack', 'CategoryName')
$script:PlToggleSearchFields = @('Label', 'CheckId', 'Status', 'Severity', 'Current')
$script:PlSearchTermCache = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)

function Get-PlUiSearchTerms {
    <#
    .SYNOPSIS
        Returns the terms of what a search box holds, worked out once per text.
    .DESCRIPTION
        A filter asks for the terms once per row; Get-PlSearchTerms runs once for each text typed instead.
    .PARAMETER Text
        What the search box holds.
    #>
    param([string]$Text)
    if (-not $Text) { return [string[]]@() }
    if (-not $script:PlSearchTermCache.ContainsKey($Text)) {
        if ($script:PlSearchTermCache.Count -gt 64) { $script:PlSearchTermCache.Clear() }
        $script:PlSearchTermCache[$Text] = @(Get-PlSearchTerms -Query $Text)
    }
    return [string[]]$script:PlSearchTermCache[$Text]
}

function Get-PlSearchStatusText {
    <#
    .SYNOPSIS
        Says what a search of several terms found: how many rows are shown, and which terms matched no row.
    .DESCRIPTION
        Empty for a search of one term, which needs no sentence. A term that matched no row is named, so a check
        id mistyped or missing from a pasted list does not go unseen.
    .PARAMETER Text
        What the search box holds.
    .PARAMETER Rows
        Every row of the list, whatever the filters show.
    .PARAMETER Fields
        The fields the search looks in.
    .PARAMETER Shown
        How many rows the list shows.
    .PARAMETER What
        What a row is, in the plural: checks, switches.
    .PARAMETER Hint
        A sentence to add when rows are shown.
    #>
    param([string]$Text, [object[]]$Rows, [string[]]$Fields, [int]$Shown, [string]$What, [string]$Hint = '')
    $terms = @(Get-PlUiSearchTerms -Text $Text)
    if ($terms.Count -lt 2) { return '' }
    $none = New-Object System.Collections.Generic.List[string]
    foreach ($t in $terms) {
        $hit = $false
        foreach ($r in @($Rows)) {
            if ($null -eq $r) { continue }
            if (Test-PlSearchMatch -Text (Get-PlSearchText -Item $r -Fields $Fields) -Terms @($t)) { $hit = $true; break }
        }
        if (-not $hit) { $none.Add($t) }
    }
    $s = 'Showing {0} {1} for {2} search terms.' -f $Shown, $What, $terms.Count
    if ($Shown -gt 0 -and $Hint) { $s += ' ' + $Hint }
    if ($none.Count -gt 0) { $s += ' Nothing matches: {0}.' -f ($none -join ', ') }
    return $s
}

function Update-PlSearchStatus {
    <#
    .SYNOPSIS
        Puts what a search of several terms found in the status bar, for the Security settings or the Quick
        hardening tab. When the search is cleared, the bar shows again what it showed before.
    .PARAMETER Grid
        GridChecks or GridToggles.
    #>
    param([string]$Grid)
    $c = $script:Ui.C
    if ($Grid -eq 'GridToggles') {
        $t = Get-PlSearchStatusText -Text ([string]$c.TxtToggleSearch.Text) -Rows @($script:Ui.ToggleRows) -Fields $script:PlToggleSearchFields -Shown ([int]$c.GridToggles.Items.Count) -What 'switches'
    }
    else {
        $t = Get-PlSearchStatusText -Text ([string]$c.TxtCheckSearch.Text) -Rows @($script:Ui.Results) -Fields $script:PlCheckSearchFields -Shown ([int]$c.GridChecks.Items.Count) -What 'checks' -Hint 'Ctrl+A in the list selects them all, for Harden selected or Revert selected.'
    }
    # Still our own sentence there: nothing else was reported since.
    $now = [string]$c.TxtStatus.Text
    $ours = ($script:Ui.SearchNote -and $now -ceq $script:Ui.SearchNote)
    if ($t) {
        if (-not $ours) { $script:Ui.SearchBefore = $now }
        $script:Ui.SearchNote = $t
        $c.TxtStatus.Text = $t
    }
    elseif ($ours) {
        $script:Ui.SearchNote = ''
        $c.TxtStatus.Text = $script:Ui.SearchBefore
    }
}

function Test-PlToggleFilter {
    <#
    .SYNOPSIS
        Decides whether a row of the Quick hardening tab is visible under its search box.
    .PARAMETER Item
        The switch row.
    #>
    param($Item)
    $terms = @(Get-PlUiSearchTerms -Text ([string]$script:Ui.C.TxtToggleSearch.Text))
    if ($terms.Count -eq 0) {
        $other = $script:Ui.OtherIds
        return ($null -eq $other -or $other.Count -eq 0 -or [bool]$script:Ui.C.ChkToggleOther.IsChecked -or -not $other.ContainsKey([string]$Item.CheckId))
    }
    return (Test-PlSearchMatch -Text (Get-PlSearchText -Item $Item -Fields $script:PlToggleSearchFields) -Terms $terms)
}

function Test-PlCheckFilter {
    <#
    .SYNOPSIS
        Decides whether a check result is visible under the current category, status, changed and search
        filters.
    .PARAMETER Item
        The check result row.
    #>
    param($Item)
    $c = $script:Ui.C
    $terms = @(Get-PlUiSearchTerms -Text ([string]$c.TxtCheckSearch.Text))
    if ($terms.Count -gt 0) {
        $hay = Get-PlSearchText -Item $Item -Fields $script:PlCheckSearchFields
        if (-not (Test-PlSearchMatch -Text $hay -Terms $terms)) { return $false }
    }
    $cat = [string]$c.CmbCat.SelectedItem
    if ($cat -and $cat -ne 'All categories' -and $Item.CategoryName -ne $cat) { return $false }
    $st = [string]$c.CmbStatus.SelectedItem
    if ($st -eq 'Fail + Warn') { if ($Item.Status -notin @('Fail', 'Warn')) { return $false } }
    elseif ($st -and $st -ne 'All' -and $Item.Status -ne $st) { return $false }
    if ($c.ChkChanged.IsChecked -and $Item.DefaultState -ne 'Changed') { return $false }
    # Windows 10: a setting only another Windows has is listed when it is asked for (Set-PlOtherWindowsView).
    $other = $script:Ui.OtherIds
    if ($null -ne $other -and $other.Count -gt 0 -and $terms.Count -eq 0 -and $st -ne 'N/A' -and -not $c.ChkOtherWin.IsChecked -and $other.ContainsKey([string]$Item.Id)) { return $false }
    return $true
}

function Set-PlOtherWindowsView {
    <#
    .SYNOPSIS
        On Windows 10, finds the checks whose setting only another version of Windows has, and shows the boxes that
        list them (1.36.0).
    .DESCRIPTION
        66 of the checks are not for Windows 10 22H2, nearly all of them for Windows 11. There they stood between
        the others, greyed and N/A, and nothing on the PC could change that. The lists leave them out until the box
        is ticked, a search finds them or the status N/A is chosen. Reports keep every row. On Windows 11 nothing
        is found, no box is shown, and the lists are what they were.
    #>
    $c = $script:Ui.C
    $ids = (New-PlMap)
    $sw = 0
    $build = Get-PlBuildNumber
    if ($build -gt 0 -and $build -lt $script:PlFirstWindows11) {
        foreach ($k in @((Get-PlCatalog).checks)) {
            if ($null -eq $k.applies -or -not (Test-PlOtherWindows -Check $k -Build $build)) { continue }
            $ids[[string]$k.id] = $true
            if ([string](Get-PlField $k 'toggle' '')) { $sw++ }
        }
    }
    $script:Ui.OtherIds = $ids
    if ($ids.Count -gt 0) {
        $c.ChkOtherWin.Content = ('Other Windows versions ({0})' -f $ids.Count)
        $c.ChkOtherWin.Visibility = [System.Windows.Visibility]::Visible
    }
    if ($sw -gt 0) {
        $c.ChkToggleOther.Content = ('Other Windows versions ({0})' -f $sw)
        $c.ChkToggleOther.Visibility = [System.Windows.Visibility]::Visible
    }
}

function Test-PlInvFilter {
    <#
    .SYNOPSIS
        Decides whether an inventory item is visible under the current inventory filters.
    .PARAMETER Item
        The inventory row.
    #>
    param($Item)
    $c = $script:Ui.C
    $q = [string]$c.TxtInvSearch.Text
    if ($q) {
        $hay = Get-PlSearchText -Item $Item -Fields @('Name', 'Path', 'Command', 'Publisher', 'Company', 'Reasons', 'Location', 'FindingText', 'Related')
        if ($hay.IndexOf($q, [StringComparison]::OrdinalIgnoreCase) -lt 0) { return $false }
    }
    $k = [string]$c.CmbKind.SelectedItem
    if ($k -and $k -ne 'All' -and $Item.Kind -ne $k) { return $false }
    # What a check reports is shown, also when it is a part of Windows: the count on the Overview tab includes it.
    if ($c.ChkNonDefault.IsChecked -and -not $Item.NonDefault -and -not $Item.FindingText) { return $false }
    if ($c.ChkFlagged.IsChecked -and $Item.SevRank -lt 2) { return $false }
    return $true
}

function Test-PlDriftFilter {
    <#
    .SYNOPSIS
        Decides whether a snapshot difference is visible under the current filters.
    .PARAMETER Item
        The difference row.
    #>
    param($Item)
    $c = $script:Ui.C
    $a = [string]$c.CmbSnapArea.SelectedItem
    if ($a -and $a -ne 'All' -and $Item.Area -ne $a) { return $false }
    $q = [string]$c.TxtSnapSearch.Text
    if ($q) {
        $hay = Get-PlSearchText -Item $Item -Fields @('Setting', 'Reference', 'Current', 'CheckId', 'Change')
        if ($hay.IndexOf($q, [StringComparison]::OrdinalIgnoreCase) -lt 0) { return $false }
    }
    return $true
}

function Set-PlDriftView {
    <#
    .SYNOPSIS
        Shows snapshot differences and their summary on the Compare tab.
    .PARAMETER Rows
        Difference rows.
    .PARAMETER Summary
        The summary built by Get-PlDriftSummary.
    #>
    param([object[]]$Rows, [string]$Summary)
    $script:Ui.Drift = @($Rows)
    $script:Ui.DriftSummary = $Summary
    $c = $script:Ui.C
    $script:Ui.DriftView = [System.Windows.Data.CollectionViewSource]::GetDefaultView($script:Ui.Drift)
    $script:Ui.DriftView.Filter = [Predicate[object]]{ param($o) Test-PlDriftFilter -Item $o }
    $c.GridDrift.ItemsSource = $script:Ui.DriftView
    $c.CmbSnapArea.ItemsSource = @('All') + @($Rows | ForEach-Object { $_.Area } | Sort-Object -Unique)
    $c.CmbSnapArea.SelectedIndex = 0
    $c.TxtSnap.Text = $Summary
    $c.TxtStatus.Text = $Summary
    Write-PlLog $Summary
}

function Update-PlOverview {
    <#
    .SYNOPSIS
        Refreshes the Overview tab: score, counts, top findings and categories.
    #>
    $c = $script:Ui.C
    $results = @($script:Ui.Results)
    $c.Cards.Children.Clear()
    $counts = Get-PlScanCounts -Results $results
    $score = Get-PlPostureScore -Results $results
    $inv = @($script:Ui.Inventory)
    $cards = (New-PlOrderedMap)
    $cards['Posture score'] = $(if ($null -ne $score) { [string]$score } else { 'n/a' })
    foreach ($k in @('Fail', 'Warn', 'Pass', 'NeedsAdmin')) { $cards[$k] = [string]$counts[$k] }
    $bl = Get-PlBaselineCompliance -Results $results
    if ($null -ne $bl -and $null -ne $bl.Percent) { $cards[('MS baseline ({0}/{1})' -f $bl.Pass, $bl.Total)] = ([string]$bl.Percent + '%') }
    # A scan of the settings only leaves the list of an earlier scan in the window: its counts say so (1.33.0).
    $old = ''
    if ($inv.Count -gt 0 -and $null -ne $script:Ui.LastScan -and $null -eq $script:Ui.LastScan.Inventory) { $old = ' (earlier scan)' }
    $cards[('Flagged items' + $old)] = [string]@($inv | Where-Object { $_.SevRank -ge 3 }).Count
    $cards[('Not default Windows' + $old)] = [string]@($inv | Where-Object { $_.NonDefault }).Count
    foreach ($k in $cards.Keys) {
        $b = New-Object System.Windows.Controls.Border
        $b.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'Pl.Card')
        $b.SetResourceReference([System.Windows.Controls.Border]::BorderBrushProperty, 'Pl.Brand')
        $b.BorderThickness = New-Object System.Windows.Thickness(4, 0, 0, 0)
        $b.Padding = New-Object System.Windows.Thickness(12, 6, 12, 6)
        $b.Margin = New-Object System.Windows.Thickness(0, 0, 8, 8)
        $sp = New-Object System.Windows.Controls.StackPanel
        $t1 = New-Object System.Windows.Controls.TextBlock
        $t1.Text = $cards[$k]; $t1.FontSize = 24; $t1.FontWeight = [System.Windows.FontWeights]::Bold
        $t2 = New-Object System.Windows.Controls.TextBlock
        $t2.Text = $k; $t2.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Pl.Muted')
        [void]$sp.Children.Add($t1); [void]$sp.Children.Add($t2)
        $b.Child = $sp
        [void]$c.Cards.Children.Add($b)
    }
    # The row the person was on, and the keyboard with it, stay after a re-check (1.34.0).
    $top = [string](Get-PlField $c.GridTop.SelectedItem 'Id' ''); $cat = [string](Get-PlField $c.GridCats.SelectedItem 'Category' '')
    $topIn = [bool]$c.GridTop.IsKeyboardFocusWithin; $catIn = [bool]$c.GridCats.IsKeyboardFocusWithin
    $c.GridTop.ItemsSource = @($results | Where-Object { $_.Status -in @('Fail', 'Warn') -and [string]$_.Category -ne 'MSB' } | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'StatusRank', 'Id' | Select-Object -First 40)
    $rows = foreach ($g in @($results | Group-Object -Property CategoryName)) {
        $s = @($g.Group | ForEach-Object { $_.Status })
        [pscustomobject]@{
            Category = $g.Name
            Fail     = @($s | Where-Object { $_ -eq 'Fail' }).Count
            Warn     = @($s | Where-Object { $_ -eq 'Warn' }).Count
            Pass     = @($s | Where-Object { $_ -eq 'Pass' }).Count
            Other    = @($s | Where-Object { $_ -notin @('Fail', 'Warn', 'Pass') }).Count
        }
    }
    $c.GridCats.ItemsSource = @($rows | Sort-Object -Property @{ Expression = 'Fail'; Descending = $true }, 'Category')
    if ($top) { Select-PlRowAgain -Grid $c.GridTop -Field 'Id' -Value $top -Focus $topIn }
    if ($cat) { Select-PlRowAgain -Grid $c.GridCats -Field 'Category' -Value $cat -Focus $catIn }
}

function Select-PlRowAgain {
    <#
    .SYNOPSIS
        Selects the row of a list that was filled again, by the value of one field.
    .PARAMETER Grid
        The list.
    .PARAMETER Field
        The property that tells its rows apart.
    .PARAMETER Value
        Its value in the row to select.
    .PARAMETER Focus
        The keyboard was in the list and goes back to that row.
    #>
    param($Grid, [string]$Field, [string]$Value, [bool]$Focus = $false)
    try {
        $row = $null
        foreach ($r in @($Grid.ItemsSource)) { if ([string](Get-PlField $r $Field '') -ceq $Value) { $row = $r; break } }
        if ($null -eq $row) { return }
        $Grid.SelectedItem = $row
        if ($Grid.Columns.Count -gt 0) { $Grid.CurrentCell = New-Object System.Windows.Controls.DataGridCellInfo($row, $Grid.Columns[0]) }
        if ($Focus) { $Grid.UpdateLayout(); [void]$Grid.Focus() }
    }
    catch { Write-PlLog ('Could not select the row again: ' + $_.Exception.Message) 'Warn' }
}

function Set-PlRowFields {
    <#
    .SYNOPSIS
        Sets properties of a row object, and adds the ones it does not have.
    .DESCRIPTION
        Written to the object directly: Add-Member costs about a millisecond a call, and a scan brings hundreds of
        rows with seven such fields each, on the thread of the window.
    .PARAMETER Row
        The row.
    .PARAMETER Fields
        Property name -> value.
    #>
    param($Row, [System.Collections.IDictionary]$Fields)
    $props = $Row.PSObject.Properties
    foreach ($k in $Fields.Keys) {
        $p = $props[[string]$k]
        if ($null -ne $p) { $p.Value = $Fields[$k] } else { $props.Add([System.Management.Automation.PSNoteProperty]::new([string]$k, $Fields[$k])) }
    }
}

function Set-PlRowSwitch {
    <#
    .SYNOPSIS
        Gives a check result the three fields its Hardened tick box shows: SwitchOn, SwitchCan and SwitchTip.
    .DESCRIPTION
        Worked out once when a result arrives (Get-PlRowSwitch), so drawing and scrolling the lists costs nothing.
        A click works it out again from the row, so a box can never run something its row no longer offers.
    .PARAMETER Row
        The check result.
    #>
    param($Row)
    if ($null -eq $Row) { return }
    $on = $false
    $can = $false
    $tip = ''
    try {
        $sw = Get-PlRowSwitch -Row $Row -IsAdmin ([bool]$script:Pl.IsAdmin)
        $on = [bool]$sw.On
        $can = [bool]$sw.Can
        $tip = [string]$sw.Tip
    }
    catch { $tip = 'The switch of this row could not be worked out: ' + $_.Exception.Message }
    Set-PlRowFields -Row $Row -Fields @{ SwitchOn = $on; SwitchCan = $can; SwitchTip = $tip }
    # A tick that the new reading has made pointless goes: the box has no switch now, or the setting is already
    # where it was ticked to (applied, or changed somewhere else).
    $id = [string](Get-PlField $Row 'Id' '')
    $ticks = Get-PlTicks
    if ($id -and $ticks.Contains($id) -and (-not $can -or $on -eq [bool]$ticks[$id].Want)) { $ticks.Remove($id) }
    Set-PlRowTick -Row $Row -Id $id
}

function Get-PlTicks {
    <#
    .SYNOPSIS
        Returns the ticked Hardened boxes: check id -> @{ Want; Id }, in the order they were ticked.
    .DESCRIPTION
        A tick is a change the user chose and Review and apply has not made yet. Want is the position the box
        was ticked to, Id the command that gets it there (Harden, Default or Off); Start-PlTickReview works the
        command out again from the row before anything is planned.
    #>
    if ($null -eq $script:Ui) { return , (New-PlOrderedMap) }
    if ($null -eq $script:Ui.Ticks) { $script:Ui.Ticks = (New-PlOrderedMap) }
    return , $script:Ui.Ticks
}

function Set-PlRowTick {
    <#
    .SYNOPSIS
        Gives a row of a list of settings what its Hardened box shows with the ticks taken into account:
        SwitchShow (the position shown), SwitchMark (a tick waits for Review and apply), SwitchEdge (the frame
        of a waiting tick) and SwitchHint (the tooltip).
    .PARAMETER Row
        A check result, or a row of the Quick hardening tab; SwitchOn and SwitchTip are on it already.
    .PARAMETER Id
        The id of the check the row stands for.
    #>
    param($Row, [string]$Id)
    if ($null -eq $Row) { return }
    $show = [bool](Get-PlField $Row 'SwitchOn' $false)
    $mark = $false
    $hint = [string](Get-PlField $Row 'SwitchTip' '')
    $ticks = Get-PlTicks
    if ($Id -and $ticks.Contains($Id)) {
        $show = [bool]$ticks[$Id].Want
        $mark = $true
        $hint = [string]$script:PlSwitchText[('Ticked' + [string]$ticks[$Id].Id)]
    }
    $edge = '0'
    if ($mark) { $edge = '2' }
    Set-PlRowFields -Row $Row -Fields @{ SwitchShow = $show; SwitchMark = $mark; SwitchEdge = $edge; SwitchHint = $hint }
}

function Switch-PlTick {
    <#
    .SYNOPSIS
        Ticks or unticks the Hardened box of a setting and returns Ticked, Unticked, or None when the row has no
        switch now (the status bar then says why).
    .DESCRIPTION
        The first click marks the change the box offers, the next one takes the mark away. Nothing is written:
        Review and apply plans every marked change in one review. What a tick does is worked out from the row
        now, not from what the box showed, so a tick is always one the row offers.
    .PARAMETER Row
        The check result.
    #>
    param($Row)
    $id = [string](Get-PlField $Row 'Id' '')
    if (-not $id) { return 'None' }
    $ticks = Get-PlTicks
    $res = 'Unticked'
    if ($ticks.Contains($id)) { $ticks.Remove($id) }
    else {
        $sw = Get-PlRowSwitch -Row $Row -IsAdmin ([bool]$script:Pl.IsAdmin)
        if ($sw.Can) {
            $ticks[$id] = @{ Want = (-not [bool]$sw.On); Id = [string]$sw.Id }
            $res = 'Ticked'
        }
        else {
            $script:Ui.C.TxtStatus.Text = ('Not ticked: ' + [string]$sw.Tip)
            $res = 'None'
        }
    }
    Update-PlTickRows -Id $id
    Update-PlTickBar
    return $res
}

function Update-PlTickRows {
    <#
    .SYNOPSIS
        Shows the tick of one check in every list that has its Hardened box: the fields of its rows, then the boxes
        on screen, which do not see a field change by themselves (the rows are plain objects).
    .PARAMETER Id
        The id of the check.
    #>
    param([string]$Id)
    $c = $script:Ui.C
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($script:Ui.Results)) { if ($null -ne $r -and [string]$r.Id -eq $Id) { Set-PlRowTick -Row $r -Id $Id; $rows.Add($r) } }
    foreach ($r in @($script:Ui.ToggleRows)) { if ($null -ne $r -and [string]$r.CheckId -eq $Id) { Set-PlRowTick -Row $r -Id $Id; $rows.Add($r) } }
    # Top findings keeps the rows of the last scan while a new one fills the results.
    foreach ($r in @($c.GridTop.ItemsSource)) { if ($null -ne $r -and [string]$r.Id -eq $Id -and -not $rows.Contains($r)) { Set-PlRowTick -Row $r -Id $Id; $rows.Add($r) } }
    foreach ($gn in @('GridChecks', 'GridTop', 'GridToggles')) {
        $col = @($c[$gn].Columns | Where-Object { [string]$_.Header -eq 'Hardened' }) | Select-Object -First 1
        if ($null -eq $col) { continue }
        foreach ($r in $rows) {
            # A row that is not on screen has no cell yet; it reads the fields when it is drawn.
            $cell = $col.GetCellContent($r)
            if ($null -ne $cell) { Update-PlCellView -Element $cell }
        }
    }
}

function Update-PlCellView {
    <#
    .SYNOPSIS
        Makes what a cell shows read its row again: its data context is taken away and given back, so every
        binding in it reads its field anew.
    .PARAMETER Element
        What the cell shows (GetCellContent of the column), or the root of the cell template.
    #>
    param($Element)
    if ($null -eq $Element) { return }
    $el = $Element
    # A template column hands back the presenter of the cell; the bindings sit on what its template made.
    if ($el -is [System.Windows.Controls.ContentPresenter] -and [System.Windows.Media.VisualTreeHelper]::GetChildrenCount($el) -gt 0) { $el = [System.Windows.Media.VisualTreeHelper]::GetChild($el, 0) }
    $el.DataContext = $null
    $el.ClearValue([System.Windows.FrameworkElement]::DataContextProperty)
}

function Update-PlTickBar {
    <#
    .SYNOPSIS
        Shows the bar above the status bar while boxes are ticked: how many changes, of which kind, and the
        Review and apply and Clear ticks buttons. Hidden when nothing is ticked.
    #>
    $c = $script:Ui.C
    $ticks = Get-PlTicks
    if ($ticks.Count -eq 0) {
        $c.BarTicks.Visibility = [System.Windows.Visibility]::Collapsed
        $c.TxtTicks.Text = ''
        return
    }
    $n = @{ Harden = 0; Default = 0; Off = 0 }
    foreach ($v in @($ticks.Values)) { $n[[string]$v.Id] = [int]$n[[string]$v.Id] + 1 }
    $parts = New-Object System.Collections.Generic.List[string]
    if ($n['Harden'] -gt 0) { $parts.Add(('{0} to harden' -f $n['Harden'])) }
    if ($n['Default'] -gt 0) { $parts.Add(('{0} back to the Windows default' -f $n['Default'])) }
    if ($n['Off'] -gt 0) { $parts.Add(('{0} to switch off' -f $n['Off'])) }
    $c.TxtTicks.Text = ('{0} change(s) ticked: {1}. Nothing is written until you apply them in the review.' -f $ticks.Count, ($parts -join ', '))
    $c.BarTicks.Visibility = [System.Windows.Visibility]::Visible
}

function Clear-PlTicks {
    <#
    .SYNOPSIS
        Takes ticks away, those of the given checks or every one, and returns how many went. Nothing is written.
    .PARAMETER Ids
        The ids of the checks.
    .PARAMETER All
        Take every tick away (Clear ticks).
    #>
    param([string[]]$Ids, [switch]$All)
    $ticks = Get-PlTicks
    $gone = @(@($ticks.Keys) | Where-Object { $All -or @($Ids) -contains [string]$_ })
    foreach ($id in $gone) { $ticks.Remove($id) }
    foreach ($id in $gone) { Update-PlTickRows -Id ([string]$id) }
    Update-PlTickBar
    return $gone.Count
}

function Start-PlTickReview {
    <#
    .SYNOPSIS
        Review and apply: plans every ticked change in one review. Nothing is written before Apply there.
    .DESCRIPTION
        Each tick is worked out again from its row, as a click does: a row that has no switch now, or that is
        already where it was ticked to, loses its tick, and the status bar says how many did. The others are
        planned by mode (recommended value, Windows default, off) as one plan, one review and one batch of the
        journal. Apply in the review takes the ticks of the plan away; Cancel keeps them.
    #>
    $ticks = Get-PlTicks
    $modes = @{ Harden = 'Recommended'; Default = 'Default'; Off = 'Off' }
    $sources = @{ Harden = 'Ticked to harden'; Default = 'Ticked back to the Windows default'; Off = 'Ticked to switch off' }
    $ids = @{ Harden = (New-Object System.Collections.Generic.List[string]); Default = (New-Object System.Collections.Generic.List[string]); Off = (New-Object System.Collections.Generic.List[string]) }
    $dropped = 0
    foreach ($id in @($ticks.Keys)) {
        $want = [bool]$ticks[$id].Want
        $row = @($script:Ui.Results | Where-Object { $null -ne $_ -and [string]$_.Id -eq [string]$id }) | Select-Object -First 1
        $sw = $null
        if ($null -ne $row) { $sw = Get-PlRowSwitch -Row $row -IsAdmin ([bool]$script:Pl.IsAdmin) }
        if ($null -eq $sw -or -not $sw.Can -or [bool]$sw.On -eq $want -or -not $modes.ContainsKey([string]$sw.Id)) {
            $ticks.Remove($id)
            Update-PlTickRows -Id ([string]$id)
            $dropped++
            continue
        }
        $ids[[string]$sw.Id].Add([string]$id)
    }
    Update-PlTickBar
    $all = @(foreach ($k in @('Harden', 'Default', 'Off')) { $ids[$k].ToArray() })
    $why = ''
    if ($dropped -gt 0) { $why = (' {0} tick(s) were taken away: those settings cannot be switched now, or are already where they were ticked to.' -f $dropped) }
    if ($all.Count -eq 0) {
        $script:Ui.C.TxtStatus.Text = ('Nothing is ticked to apply.' + $why)
        return
    }
    $groups = @(foreach ($k in @('Harden', 'Default', 'Off')) { if ($ids[$k].Count -gt 0) { @{ Mode = $modes[$k]; CheckIds = $ids[$k].ToArray(); Source = $sources[$k] } } })
    # Reported in place when it goes through cleanly, as a change started from one row is.
    $quick = ('{0} ticked settings' -f $all.Count)
    if ($all.Count -eq 1) { $quick = [string]$all[0] }
    Start-PlJob -Job 'PlanTicks' -JobArgs @{ Groups = $groups; CheckIds = $all; Title = ('Review the ticked changes ({0})' -f $all.Count); Label = 'Ticked changes'; Quick = $quick; Ticked = $true } -Status ('Building the plan for {0} ticked change(s)...{1}' -f $all.Count, $why)
}

function Select-PlGridRows {
    <#
    .SYNOPSIS
        Selects rows of a list, scrolls the first of them into view and puts the keyboard on it. Returns how many
        rows were selected, so the caller can say what it did, or that there was nothing to show.
    .DESCRIPTION
        Every command that takes the user somewhere ends here: arriving on a tab is not enough, the rows that were
        asked for are highlighted and reachable with the arrow keys. Rows a filter hides are left out.
    .PARAMETER Grid
        The list.
    .PARAMETER Rows
        The rows to select; all rows the list shows when -All is given.
    .PARAMETER All
        Select every row the list shows.
    #>
    param($Grid, [object[]]$Rows, [switch]$All)
    $first = $null
    $n = 0
    if ($All) {
        $n = [int]$Grid.Items.Count
        if ($n -eq 0) { return 0 }
        $first = $Grid.Items[0]
        if ($Grid.SelectionMode -eq [System.Windows.Controls.DataGridSelectionMode]::Single) { $Grid.SelectedItem = $first; $n = 1 }
        else { $Grid.SelectAll() }
    }
    else {
        $shown = @(@($Rows) | Where-Object { $null -ne $_ -and $Grid.Items.Contains($_) })
        if ($shown.Count -eq 0) { return 0 }
        $first = $shown[0]
        if ($shown.Count -eq 1 -or $Grid.SelectionMode -eq [System.Windows.Controls.DataGridSelectionMode]::Single) { $Grid.SelectedItem = $first; $n = 1 }
        else {
            $Grid.UnselectAll()
            foreach ($r in $shown) { [void]$Grid.SelectedItems.Add($r) }
            $n = $shown.Count
        }
    }
    # A tab that has just come to the front has no rows on screen until it is laid out.
    try {
        $Grid.UpdateLayout()
        $Grid.ScrollIntoView($first)
        if ($Grid.Columns.Count -gt 0) { $Grid.CurrentCell = New-Object System.Windows.Controls.DataGridCellInfo($first, $Grid.Columns[0]) }
        [void]$Grid.Focus()
    }
    catch { Write-PlLog ('Could not move to the selected row: ' + $_.Exception.Message) 'Warn' }
    return $n
}

function Update-PlToggles {
    <#
    .SYNOPSIS
        Refreshes the Quick hardening tab from the latest results, keeping the selected row selected, and the bar
        of ticked changes.
    .DESCRIPTION
        A switch here is the switch of its check: the same fields as the Hardened box on the Security settings
        tab, worked out by Set-PlRowSwitch when the result arrived, and the same tick (Set-PlRowTick).
    #>
    $grid = $script:Ui.C.GridToggles
    $keep = ''
    if ($null -ne $grid.SelectedItem) { $keep = [string]$grid.SelectedItem.Label }
    $rows = foreach ($r in @($script:Ui.Results)) {
        if (-not $r.Toggle) { continue }
        $row = [pscustomobject]@{
            Label      = $r.Toggle
            CheckId    = $r.Id
            SwitchOn   = [bool](Get-PlField $r 'SwitchOn' $false)
            SwitchCan  = [bool](Get-PlField $r 'SwitchCan' $false)
            SwitchTip  = [string](Get-PlField $r 'SwitchTip' '')
            Status     = $r.Status
            Severity   = $r.Severity
            # What the columns Status and Severity sort by: their text would put Critical between High and Low.
            StatusRank = $r.StatusRank
            SevRank    = $r.SevRank
            Current    = $r.Current
            Impact     = $r.Impact
            SideEffects = $r.SideEffects
            Tip        = $r.Tip
            Reboot     = $r.Reboot
        }
        Set-PlRowTick -Row $row -Id ([string]$r.Id)
        $row
    }
    $sorted = @($rows | Sort-Object -Property Label)
    # Every row is kept apart from the view: a tick finds its row here even while the search hides it.
    $script:Ui.ToggleRows = $sorted
    $script:Ui.ToggleView = [System.Windows.Data.CollectionViewSource]::GetDefaultView($sorted)
    $script:Ui.ToggleView.Filter = [Predicate[object]]{ param($o) Test-PlToggleFilter -Item $o }
    $grid.ItemsSource = $script:Ui.ToggleView
    if ($keep) {
        $again = @($sorted | Where-Object { [string]$_.Label -eq $keep }) | Select-Object -First 1
        if ($null -ne $again) { $grid.SelectedItem = $again }
    }
    Update-PlTickBar
}

function Restore-PlScanView {
    <#
    .SYNOPSIS
        Shows the last complete scan again, or nothing when there was none, after a scan that did not end (1.32.0).
    .DESCRIPTION
        For a scan that was stopped or failed. The inventory is the one the window showed when that scan started,
        with the parts that re-checks had read again.
    #>
    $script:Ui.ScanOpen = $false
    $script:Ui.InvShown = $false
    $kept = @(@($script:Ui.InvKept) | Where-Object { $null -ne $_ })
    if ($null -ne $script:Ui.LastScan) {
        # Boxes ticked or unticked while the scan ran are not in these rows yet.
        foreach ($r in @($script:Ui.LastScan.Results)) { if ($null -ne $r) { Set-PlRowTick -Row $r -Id ([string]$r.Id) } }
        Complete-PlScanView -Scan $script:Ui.LastScan
        if ($null -eq $script:Ui.LastScan.Inventory) { Set-PlInventoryView -Items $kept; Update-PlOverview }
        return
    }
    Set-PlResultsView -Items @()
    Set-PlInventoryView -Items $kept
    Update-PlOverview
    Update-PlToggles
}

function Get-PlInvRowTarget {
    <#
    .SYNOPSIS
        Returns what tells two inventory rows with the same name and location apart: the command, and the key of
        what their first action changes (1.32.0).
    .DESCRIPTION
        Windows makes two firewall rules of one name for a program, one for TCP and one for UDP.
    .PARAMETER Item
        The inventory row.
    #>
    param($Item)
    $key = ''
    foreach ($a in @($Item.Actions)) { if ($null -ne $a) { $key = [string](Get-PlTargetKey (Get-PlField $a 'Target')); break } }
    return ([string]$Item.Command + '|' + $key)
}

function Set-PlInventoryView {
    <#
    .SYNOPSIS
        Shows inventory items on the Running & persistence tab.
    .PARAMETER Items
        Inventory items.
    #>
    param([object[]]$Items)
    # A process row also offers to disable or enable what starts it. Linked here, on the whole list, so a
    # re-check that read the services or tasks again updates what the process rows offer.
    Add-PlStarterActions -Items @($Items)
    $script:Ui.Inventory = @($Items)
    $c = $script:Ui.C
    $sorted = @($Items | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'Kind', 'Name')
    # The kind and the rows the person was working with stay chosen after a re-check read some parts again.
    $kind = [string]$c.CmbKind.SelectedItem
    $had = (New-PlMap)
    foreach ($x in @($c.GridInv.SelectedItems)) {
        if ($null -eq $x) { continue }
        $k = '{0}|{1}|{2}' -f $x.Kind, $x.Name, $x.Location
        if (-not $had.ContainsKey($k)) { $had[$k] = New-Object System.Collections.Generic.List[string] }
        $had[$k].Add((Get-PlInvRowTarget -Item $x))
    }
    # The kinds first, with no list to filter: each change of them filtered the old list and then the new one, on
    # the thread of the window, before the list was shown (1.33.0).
    $script:Ui.InvView = $null
    $kinds = @('All') + @($Items | ForEach-Object { $_.Kind } | Sort-Object -Unique)
    $c.CmbKind.ItemsSource = $kinds
    $at = 0
    for ($i = 1; $i -lt $kinds.Count; $i++) { if ([string]$kinds[$i] -eq $kind) { $at = $i } }
    $c.CmbKind.SelectedIndex = $at
    $script:Ui.InvView = [System.Windows.Data.CollectionViewSource]::GetDefaultView($sorted)
    $script:Ui.InvView.Filter = [Predicate[object]]{ param($o) Test-PlInvFilter -Item $o }
    $c.GridInv.ItemsSource = $script:Ui.InvView
    # A few rows only: each one added reads its details, and a whole list was not picked by hand.
    if ($had.Count -eq 0 -or $had.Count -gt 200) { return }
    try {
        foreach ($x in $sorted) {
            $k = '{0}|{1}|{2}' -f $x.Kind, $x.Name, $x.Location
            if (-not $had.ContainsKey($k) -or -not $had[$k].Contains((Get-PlInvRowTarget -Item $x))) { continue }
            if ($c.GridInv.Items.Contains($x)) { [void]$c.GridInv.SelectedItems.Add($x) }
        }
    }
    catch { Write-PlLog ('Could not select the inventory rows again: ' + $_.Exception.Message) 'Warn' }
}

function Set-PlResultsView {
    <#
    .SYNOPSIS
        Binds the Security settings grid to a new results collection in one step.
    .DESCRIPTION
        Binds the Security settings grid to a new results collection in one step. Clearing and re-adding
        would raise one change event per result, hundreds of them, each re-filtering the view.
    .PARAMETER Items
        Check results.
    #>
    param([object[]]$Items)
    $list = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in @($Items)) {
        # Results of a scan got their switch when they arrived one by one; anything else gets it here.
        if ($null -ne $r -and $null -eq $r.PSObject.Properties['SwitchTip']) { Set-PlRowSwitch -Row $r }
        $list.Add($r)
    }
    $script:Ui.Results = [System.Collections.ObjectModel.ObservableCollection[object]]::new($list)
    $script:Ui.CheckView = [System.Windows.Data.CollectionViewSource]::GetDefaultView($script:Ui.Results)
    $script:Ui.CheckView.Filter = [Predicate[object]]{ param($o) Test-PlCheckFilter -Item $o }
    $script:Ui.C.GridChecks.ItemsSource = $script:Ui.CheckView
}

function Complete-PlScanView {
    <#
    .SYNOPSIS
        Shows a finished scan in every tab and the status bar.
    .PARAMETER Scan
        The finished scan.
    #>
    param($Scan)
    $script:Ui.LastScan = $Scan
    $script:Ui.ScanOpen = $false
    $sorted = @($Scan.Results | Sort-Object -Property 'StatusRank', @{ Expression = 'SevRank'; Descending = $true }, 'Id')
    Set-PlResultsView -Items $sorted
    # The list is there already when this scan sent it on its own a moment ago.
    if ($null -ne $Scan.Inventory -and -not $script:Ui.InvShown) { Set-PlInventoryView -Items @($Scan.Inventory) }
    $script:Ui.InvShown = $false
    Update-PlOverview
    Update-PlToggles
    Update-PlProfileList
    $cnt = Get-PlScanCounts -Results $Scan.Results
    $script:Ui.C.TxtStatus.Text = ('Scan complete: {0} fail, {1} warn, {2} pass. Posture score {3}.' -f $cnt['Fail'], $cnt['Warn'], $cnt['Pass'], $Scan.Score)
    if ($null -eq $Scan.Inventory -and @($script:Ui.Inventory).Count -gt 0) { $script:Ui.C.TxtStatus.Text += ' The inventory was left out: the Running & persistence tab still shows an earlier one.' }
    # An empty or short list must not look like nothing was found (1.33.0).
    $errs = Get-PlField $Scan 'InventoryErrors'
    $names = @()
    if ($null -ne $errs) { $names = @(foreach ($k in $script:PlReportAreas.Keys) { if ($errs.ContainsKey($k)) { [string]$script:PlReportAreas[$k] } }) }
    if ($names.Count -gt 0) {
        $more = ''; if ($names.Count -gt 3) { $more = ' and {0} more' -f ($names.Count - 3) }
        $script:Ui.C.TxtStatus.Text += (' Not read in full: {0}{1}. The Log tab and the report say why.' -f ((@($names | Select-Object -First 3)) -join ', '), $more)
    }
    # What the status bar says when the task is done; the time it took replaced this text before 1.33.0.
    $script:Ui.QuickNote = [string]$script:Ui.C.TxtStatus.Text
}

function Update-PlResults {
    <#
    .SYNOPSIS
        Replaces re-checked results in the grids and refreshes the summaries.
    .PARAMETER Results
        Results of the re-checked checks.
    #>
    param([object[]]$Results)
    # One pass to find where each result sits: after a profile, several hundred checks are re-checked at once,
    # and looking each one up from the top was (re-checked x all results) comparisons on the window's thread.
    $pos = (New-PlMap)
    for ($i = 0; $i -lt $script:Ui.Results.Count; $i++) { $pos[[string]$script:Ui.Results[$i].Id] = $i }
    # A replaced row leaves the selection with the row it replaces. The person was working on it, so it is
    # selected again (when the filters still show it) and the keyboard stays where it was.
    $grid = $script:Ui.C.GridChecks
    $had = (New-PlMap)
    foreach ($x in @($grid.SelectedItems)) { if ($null -ne $x) { $had[[string]$x.Id] = $true } }
    $cur = ''
    if ($null -ne $grid.CurrentItem) { $cur = [string]$grid.CurrentItem.Id }
    $inside = [bool]$grid.IsKeyboardFocusWithin
    $back = New-Object System.Collections.Generic.List[object]
    foreach ($r in $Results) {
        if ($null -eq $r) { continue }
        Set-PlRowSwitch -Row $r
        $k = [string]$r.Id
        if ($pos.ContainsKey($k)) {
            $script:Ui.Results[$pos[$k]] = $r
            if ($had.ContainsKey($k)) { $back.Add($r) }
        }
    }
    try {
        foreach ($r in $back) { if ($grid.Items.Contains($r) -and -not $grid.SelectedItems.Contains($r)) { [void]$grid.SelectedItems.Add($r) } }
        $now = @($back | Where-Object { [string]$_.Id -eq $cur -and $grid.Items.Contains($_) }) | Select-Object -First 1
        if ($null -ne $now -and $grid.Columns.Count -gt 0) {
            $grid.CurrentCell = New-Object System.Windows.Controls.DataGridCellInfo($now, $grid.Columns[0])
            if ($inside) { $grid.UpdateLayout(); [void]$grid.Focus() }
        }
    }
    catch { Write-PlLog ('Could not select the re-checked row again: ' + $_.Exception.Message) 'Warn' }
    # The last scan is what Export report writes: without this, a report exported after hardening and the
    # automatic re-check still showed the results from before the change.
    $scan = $script:Ui.LastScan
    if ($null -ne $scan) {
        $scan.Results = @($script:Ui.Results)
        $scan.Score = Get-PlPostureScore -Results $scan.Results
        $scan | Add-Member -NotePropertyName 'Rechecked' -NotePropertyValue (Get-Date) -Force
    }
    Update-PlOverview
    Update-PlToggles
    try { Update-PlProfileList } catch { Write-PlLog ('Profile list failed: ' + $_.Exception.Message) 'Warn' }
    $script:Ui.C.TxtStatus.Text = ('Re-checked {0} check(s).' -f @($Results).Count)
    if (-not $script:Ui.QuickNote) { $script:Ui.QuickNote = [string]$script:Ui.C.TxtStatus.Text }
}

function Get-PlUndoText {
    <#
    .SYNOPSIS
        Says in one sentence how a check's change is reversed.
    .DESCRIPTION
        One sentence on how the check's change is reversed, judged from the result's targets.
    .PARAMETER R
        The check result shown in the detail pane.
    #>
    param($R)
    if ([string]$R.Status -eq 'N/A') { return 'Not applicable on this PC, so there is nothing to change or undo.' }
    # Judge by the target rows, not CanHarden: a check that needs elevation to read has no CanHarden yet.
    $rows = @(@($R.Targets) | Where-Object { -not [bool](Get-PlField $_ 'Readonly' $false) })
    if ($rows.Count -eq 0) {
        # No rows were read: the check passed because what it switches off is not installed, or it was not read
        # without elevation. Whether Palisade writes it is in the catalog (1.24.0; before, both said it only reads).
        $c = Get-PlCheckById ([string]$R.Id)
        $writes = @(@(Get-PlField $c 'targets' @()) | Where-Object { -not [bool](Get-PlField $_ 'readonly' $false) })
        if ($null -eq $c -or $writes.Count -eq 0) { return 'Nothing to undo: Palisade only reads this check.' }
        $ap = Test-PlApplies -Check $c
        if (-not $ap.Applies) { return ('Nothing to change or undo on this PC: {0}' -f [string]$ap.Reason) }
        $rows = $writes
    }
    $kinds = @($rows | ForEach-Object { [string](Get-PlField $_ 'Kind' '') } | Where-Object { $_ } | Sort-Object -Unique)
    if ($kinds -contains 'Appx') { return 'Not reversible from Palisade: a removed app has to be reinstalled from the Microsoft Store.' }
    $t = 'Every change is recorded with its before value; restore it from the Changes tab.'
    if ($kinds -contains 'Feature') { $t += ' Turning a Windows feature back on can need the installation source.' }
    if ($R.Reboot) { $t += ' Restart after restoring.' }
    return $t
}

function Add-PlDetailSection {
    <#
    .SYNOPSIS
        Appends a titled section to the detail text when it has content.
    .DESCRIPTION
        Appends a titled, blank-line separated section to the detail text when the body is not empty.
    .PARAMETER Sb
        The StringBuilder to append to.
    .PARAMETER Head
        Section heading.
    .PARAMETER Body
        Section text; nothing is appended when it is empty.
    #>
    param([System.Text.StringBuilder]$Sb, [string]$Head, [string]$Body)
    if (-not $Body) { return }
    [void]$Sb.AppendLine('')
    [void]$Sb.AppendLine($Head)
    [void]$Sb.AppendLine($Body)
}

function Get-PlCheckDetailText {
    <#
    .SYNOPSIS
        Builds the detail pane text: state, what it does, side effects, undo, why it matters and sources.
    .DESCRIPTION
        Text for the Security settings detail pane: state, what the check does, the side effects people may
        notice, how to undo it, why it matters, and the sources behind each part.
    .PARAMETER R
        The check result shown in the detail pane.
    #>
    param($R)
    if ($null -eq $R) { return '' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine(('{0}  {1}' -f $R.Id, $R.Title))
    [void]$sb.AppendLine(('Status {0} | Severity {1} | {2}' -f $R.Status, $R.Severity, $R.CategoryName))
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('Current:          ' + $R.Current)
    [void]$sb.AppendLine('Recommended:      ' + $R.Recommended)
    [void]$sb.AppendLine('Windows default:  ' + $R.Default + '   (current vs default: ' + $R.DefaultState + ')')
    Add-PlDetailSection -Sb $sb -Head 'WHAT IT DOES' -Body $R.Does
    $how = @{ VERIFIED = 'checked against the Microsoft documentation listed below'; INFERENCE = 'inferred from how the setting works' }[[string]$R.EffBasis]
    $head = 'SIDE EFFECTS YOU MAY NOTICE'
    if ($how) { $head += ' (' + $how + ')' }
    Add-PlDetailSection -Sb $sb -Head $head -Body $R.SideEffects
    $before = ('Impact {0}{1}' -f $R.Impact, $(if ($R.Advice) { ': ' + $R.Advice } else { '' }))
    $before += "`r`nRestart required: " + $(if ($R.Reboot) { 'yes' } else { 'no' })
    $before += "`r`nUndo: " + (Get-PlUndoText -R $R)
    Add-PlDetailSection -Sb $sb -Head 'BEFORE YOU APPLY' -Body $before
    [void]$sb.AppendLine('')
    if ($R.Toggle) { [void]$sb.AppendLine('Quick toggle:     ' + $R.Toggle) }
    [void]$sb.AppendLine('Profiles:         ' + $R.Profiles)
    $names = (Get-PlCatalog).attackNames
    $att = @(@($R.AttackIds) | ForEach-Object { $n = [string](Get-PlField $names $_ ''); if ($n) { $_ + ' ' + $n } else { $_ } })
    [void]$sb.AppendLine('ATT&CK:           ' + ($att -join '; ') + '   (Enterprise v' + [string](Get-PlCatalog).attackVersion + ')')
    Add-PlDetailSection -Sb $sb -Head 'WHY IT MATTERS' -Body $R.Risk
    if ($R.Detail) { Add-PlDetailSection -Sb $sb -Head 'DETAIL' -Body ([string]$R.Detail) }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('Basis: ' + $R.Basis)
    foreach ($u in @($R.Refs)) { [void]$sb.AppendLine('  ' + $u) }
    $extra = @(@($R.EffRefs) | Where-Object { $_ -and @($R.Refs) -notcontains $_ })
    if ($extra.Count -gt 0) {
        [void]$sb.AppendLine('Side-effect sources:')
        foreach ($u in $extra) { [void]$sb.AppendLine('  ' + $u) }
    }
    return $sb.ToString()
}

function Format-PlDetailLines {
    <#
    .SYNOPSIS
        Marks the second and later lines of a value with a gutter, so a line break inside a command or a script
        cannot pass for a new field of the detail text.
    .PARAMETER Text
        Value that may have several lines.
    #>
    param([string]$Text)
    if (-not $Text -or ($Text.IndexOf([char]10) -lt 0 -and $Text.IndexOf([char]13) -lt 0)) { return $Text }
    return (($Text -replace '\r\n?|\n', "`n").Replace("`n", "`r`n    | "))
}

function Get-PlInvDetailText {
    <#
    .SYNOPSIS
        Builds the detail text of an inventory item.
    .PARAMETER I
        The inventory item shown in the detail pane.
    #>
    param($I)
    if ($null -eq $I) { return '' }
    $lines = @(
        ('{0}: {1}' -f $I.Kind, $I.Name),
        ('Severity {0} (score {1}) | Origin {2} | Not default Windows: {3}' -f $I.Severity, $I.Score, $I.Origin, $I.NonDefault),
        ('Signer: {0}   Company: {1}' -f $I.Publisher, $I.Company),
        ('Path: {0}   [{1}]' -f $I.Path, $I.PathClass),
        ('Command: ' + (Format-PlDetailLines -Text ([string]$I.Command)))
    )
    if ($I.Payload) { $lines += ('Payload: ' + $I.Payload) }
    $lines += @(('Location: ' + $I.Location), ('State: {0}   User: {1}   PID: {2}' -f $I.State, $I.User, $I.ProcessId), ('Why flagged: ' + $I.Reasons), ('Related checks: ' + $I.FindingText))
    if ($I.Detail) { $lines += ('Detail: ' + (Format-PlDetailLines -Text ([string]$I.Detail))) }
    if ($I.ActionText) { $lines += ('Available actions: ' + $I.ActionText) }
    return ($lines -join "`r`n")
}

function Update-PlJournalView {
    <#
    .SYNOPSIS
        Reloads the change journal and shows its batches and entries.
    .PARAMETER Path
        Journal or change file to show; the default journal when empty.
    #>
    param([string]$Path)
    $c = $script:Ui.C
    if (-not $Path) { $Path = $script:Pl.JournalPath }
    if (-not $Path) { $c.TxtJournal.Text = 'No journal location.'; return }
    $j = Read-PlJournal -Path $Path
    $script:Ui.JournalSource = $Path
    $own = ($Path -eq $script:Pl.JournalPath)
    $src = 'This computer''s journal'
    if (-not $own) { $src = 'Loaded change file' }
    if (-not $j.Exists) { $c.TxtJournal.Text = ('{0}: {1} (no changes recorded yet).' -f $src, $Path) }
    else {
        $integrity = 'hash chain intact'
        if (-not $j.ChainOk) { $integrity = ('HASH CHAIN BROKEN at line {0}: entries from that line on are untrusted' -f $j.FirstBadLine) }
        if (-not $j.OwnerTrusted) { $integrity += ('; its entries are untrusted, because ' + [string](Get-PlField $j 'Doubt' 'the file is not owned by Administrators or SYSTEM')) }
        $c.TxtJournal.Text = ('{0}: {1} | {2} entries | {3}' -f $src, $Path, $j.Count, $integrity)
    }
    $c.GridBatches.ItemsSource = @(Get-PlJournalBatches -Records @($j.Records))
    $c.GridEntries.ItemsSource = $null
}

function Get-PlEntryRows {
    <#
    .SYNOPSIS
        Turns journal records into rows for the entries grid.
    .PARAMETER Records
        Journal records as returned by Read-PlJournal.
    #>
    param([object[]]$Records)
    foreach ($r in $Records) {
        $e = $r.Entry
        # Shown text: the entries of a loaded change file are whatever its author wrote. Record keeps the entry.
        [pscustomobject]@{
            Time = (ConvertTo-PlVisibleText -Text ([string]$e.time)); Action = (ConvertTo-PlVisibleText -Text ([string]$e.action))
            CheckId = (ConvertTo-PlVisibleText -Text ([string]$e.checkId)); Location = (ConvertTo-PlVisibleText -Text ([string]$e.location))
            Before = (ConvertTo-PlVisibleText -Text ([string]$e.beforeText) -KeepLines); After = (ConvertTo-PlVisibleText -Text ([string]$e.afterText) -KeepLines)
            ReadBack = (ConvertTo-PlVisibleText -Text ([string]$e.verifiedText) -KeepLines); Result = (ConvertTo-PlVisibleText -Text ([string]$e.result))
            Reversible = [bool]$e.reversible; Trusted = [bool]$r.Trusted; Record = $r
        }
    }
}

function Get-PlSelectedJournalRecords {
    <#
    .SYNOPSIS
        Returns the journal records selected in the batches or entries grid.
    #>
    $c = $script:Ui.C
    $sel = @($c.GridEntries.SelectedItems)
    if ($sel.Count -gt 0) { return @($sel | ForEach-Object { $_.Record }) }
    $b = @($c.GridBatches.SelectedItems)
    return @($b | ForEach-Object { $_.Records })
}

function Complete-PlApplyView {
    <#
    .SYNOPSIS
        Shows the outcome of an apply, restore or replay.
    .DESCRIPTION
        A change that was started from one row and went through without a problem is reported in place: the
        window stays on its tab, the status bar says what was written (it stays there after the row has been
        read again, see Complete-PlJob), and the row shows the new state. Everything else gets the summary box
        with the offer of the change report, and then the Changes tab with the new batch selected.
    .PARAMETER Data
        The apply summary sent by the worker.
    #>
    param($Data)
    $s = $Data.Summary
    $quick = [string](Get-PlField $Data 'Quick' '')
    $items = @($Data.Items)
    $done = @($items | Where-Object { $_.Action -eq 'Inventory' -and $_.Status -in @('Applied', 'NotEffective') })
    if ($done.Count -gt 0) {
        # The key of every action, worked out once: per change it took seconds with a few hundred of them.
        $byKey = (New-PlMap)
        foreach ($inv in @($script:Ui.Inventory)) {
            if ($null -eq $inv) { continue }
            foreach ($a in @($inv.Actions)) {
                if ($null -eq $a) { continue }
                $k = [string](Get-PlTargetKey $a.Target)
                if (-not $byKey.ContainsKey($k)) { $byKey[$k] = New-Object System.Collections.Generic.List[object] }
                $byKey[$k].Add($inv)
            }
        }
        foreach ($it in $done) {
            if (-not $byKey.ContainsKey([string]$it.Key)) { continue }
            foreach ($inv in $byKey[[string]$it.Key]) { $inv.State = ('Changed: ' + $it.VerifiedText + ' (rescan or re-check to refresh)') }
        }
        if ($null -ne $script:Ui.InvView) { $script:Ui.InvView.Refresh() }
    }
    Update-PlJournalView -Path $script:Pl.JournalPath
    $ids = @(@($Data.RecheckIds) | Where-Object { $_ } | Where-Object { $null -ne (Get-PlCheckById $_) -and [string](Get-PlField (Get-PlCheckById $_) 'stage' '') -ne 'Post' })
    if ($ids.Count -gt 0) { [void]$script:Ui.PendingJobs.Add(@{ Job = 'Recheck'; Args = @{ CheckIds = $ids }; Status = 'Re-checking changed settings...' }) }
    $msg = ('Applied: {0}   Not effective: {1}   Failed: {2}   Already compliant: {3}' -f $s.Applied, $s.NotEffective, $s.Failed, $s.NoChange)
    $ruled = @($items | Where-Object { [string]$_.Status -eq 'Skipped' -and [string]$_.Message -notlike '*change journal could not be written*' }).Count
    $jskip = [int](Get-PlField $s 'Skipped' 0) - $ruled
    # Why there is no change report, or a part of it is missing (1.33.0).
    $noReport = [string](Get-PlField $s 'ReportNote' '')
    if ($script:Ui.CloseWhenDone) {
        # The window was closed while this batch ran: it ended after the change it was working on, and nothing is asked now.
        Write-PlLog ($msg -replace '\s{2,}', ', ')
        return
    }
    if ($jskip -gt 0 -or [bool](Get-PlField $s 'JournalFailed' $false)) { $msg += ("`r`n`r`nThe change journal could not be written, so the batch stopped: {0} change(s) were not attempted." -f [Math]::Max(0, $jskip)) }
    if ($ruled -gt 0) { $msg += ("`r`n`r`n{0} ticked change(s) were not applied: the plan ruled them out (see their notes), or the setting changed after the review in a way that would make the change lower protection (the log has the reason for each)." -f $ruled) }
    if ($s.NotEffective -gt 0 -or $s.Failed -gt 0) { $msg += "`r`n`r`nSome changes did not stick. See the Changes tab and the log for the reason (for example Tamper Protection or a domain policy)." }
    if ($s.Reboot) { $msg += "`r`n`r`nRestart Windows to finish applying some changes." }
    $c = $script:Ui.C
    $new = @(@($c.GridBatches.ItemsSource) | Where-Object { $null -ne $_ -and [string]$_.Batch -eq [string]$s.Batch })
    $clean = ([int]$s.NotEffective -eq 0 -and [int]$s.Failed -eq 0 -and $jskip -le 0 -and $ruled -eq 0 -and -not [bool](Get-PlField $s 'JournalFailed' $false))
    if ($quick -and $clean) {
        # Ending a process, removing an app and the like are journaled too, and cannot be put back from there.
        $oneWay = @($items | Where-Object { [string]$_.Status -eq 'Applied' -and -not [bool](Get-PlField $_ 'Reversible' $true) }).Count
        $has = 'the entry'
        if ($s.ReportPath) { $has = 'the entry and its report' }
        $where = ('The Changes tab has {0} and can restore it.' -f $has)
        if ($oneWay -gt 0) { $where = ('The Changes tab has {0}; this change cannot be restored from there.' -f $has) }
        $note = ('Applied and verified: {0} change(s), {1}. {2}' -f $s.Applied, $quick, $where)
        if ([int]$s.Applied -eq 0 -and $items.Count -gt 1) { $note = ('Nothing was written for {0}: they were already in that state.' -f $quick) }
        elseif ([int]$s.Applied -eq 0) { $note = ('Nothing was written for {0}: it was already in that state.' -f $quick) }
        if ($s.Reboot) { $note += ' Restart Windows to finish.' }
        if ([int]$s.Applied -gt 0 -and $noReport) { $note += (' ' + $noReport) }
        $script:Ui.QuickNote = $note
        $c.TxtStatus.Text = $note
        # A change made on the Changes tab itself (restore, replay) shows its new batch there.
        if ([int]$c.Tabs.SelectedIndex -eq 4 -and $new.Count -gt 0) { [void](Select-PlGridRows -Grid $c.GridBatches -Rows $new) }
        return
    }
    if ($noReport) { $msg += ("`r`n`r`n" + $noReport) }
    if ($s.ReportPath) { $msg += "`r`n`r`nOpen the change report now?" }
    $btn = 'OK'
    if ($s.ReportPath) { $btn = 'YesNo' }
    $ans = Show-PlMessage -Text $msg -Title 'Changes applied' -Buttons $btn
    if ($s.ReportPath -and [string]$ans -eq 'Yes') { Open-PlDocument -Path $s.ReportPath }
    $c.Tabs.SelectedIndex = 4
    if ($new.Count -gt 0) {
        [void](Select-PlGridRows -Grid $c.GridBatches -Rows $new)
        $c.TxtStatus.Text = ('The new batch is selected on the Changes tab: {0} change(s). Its changes are listed below it.' -f [int]$new[0].Count)
    }
}

function New-PlReviewWindow {
    <#
    .SYNOPSIS
        Builds the review dialog for a plan, filled and wired but not shown.
    .DESCRIPTION
        Separate from showing it, so a test can build the dialog and click in it. Apply closes the dialog only
        when something is ticked; with nothing ticked it says so and stays open. A plan of one change shows that
        change's note at once, and one that was started from a row puts the keyboard on Apply.
    .PARAMETER Plan
        The plan to review (Title, Items, RecheckIds, and Quick for a change started from one row).
    #>
    param($Plan)
    $items = @($Plan.Items)
    $quick = [string](Get-PlField $Plan 'Quick' '')
    # The same rule as Invoke-PlPlan and -Include: rows the plan ruled out cannot be ticked.
    foreach ($i in $items) { $i | Add-Member -NotePropertyName CanTick -NotePropertyValue ([bool](Test-PlItemApplicable $i)) -Force }
    $w = New-PlWindow -Xaml $script:PlReviewXaml -Dialog
    $win = $w.Window; $rc = $w.C
    $title = [string]$Plan.Title
    if (-not $title) { $title = 'Review changes' }
    $win.Title = $title
    $rc.TxtReviewTitle.Text = $title
    $inc = @($items | Where-Object { $_.Include }).Count
    $head = ('{0} change(s) proposed, {1} selected. Nothing is applied until you click Apply. Each change is verified by reading it back and recorded with its before and after values in the change journal.' -f $items.Count, $inc)
    if (-not $script:Pl.IsAdmin) { $head += ' This session is not elevated: this is a preview only.'; $rc.BtnApply.IsEnabled = $false }
    $rc.TxtReviewHead.Text = $head
    $rc.GridPlan.ItemsSource = $items
    $rc.GridPlan.AddHandler([System.Windows.Controls.Primitives.ToggleButton]::ClickEvent, [System.Windows.RoutedEventHandler]{
            param($sender, $e)
            $cb = $e.OriginalSource
            if ($cb -is [System.Windows.Controls.CheckBox] -and $null -ne $cb.DataContext) {
                if (Test-PlItemApplicable $cb.DataContext) { $cb.DataContext.Include = [bool]$cb.IsChecked }
                else { $cb.IsChecked = $false; $cb.DataContext.Include = $false }
            }
        })
    $rc.GridPlan.Add_SelectionChanged({
            $sel = $this.SelectedItem
            if ($null -eq $sel) { return }
            $txt = ('{0} | {1}' -f $sel.Title, $sel.Source)
            if ($sel.Note) { $txt += "`r`n" + $sel.Note }
            if (-not $sel.Reversible) { $txt += "`r`nThis change cannot be undone from the journal." }
            if ($sel.Tip) { $txt += "`r`n`r`n" + $sel.Tip }
            $this.Tag.Text = $txt
        })
    $rc.GridPlan.Add_CopyingRowClipboardContent({ param($sender, $e) try { Protect-PlCopiedRow -EventArgs $e } catch { Show-PlError $_ } })
    $rc.GridPlan.Tag = $rc.TxtReviewNote
    $rc.TxtReviewNote.Text = 'Select a change to see what it does and the side effects you may notice. Hovering over a row shows the same summary.'
    $rc.BtnSelAll.Tag = $rc.GridPlan
    $rc.BtnSelNone.Tag = $rc.GridPlan
    # "Select all" leaves blocked items and items that start unticked for safety for the user to tick one by one.
    $rc.BtnSelAll.Add_Click({ foreach ($i in @($this.Tag.ItemsSource)) { if (Test-PlItemBulkSelectable $i) { $i.Include = $true } }; $this.Tag.Items.Refresh() })
    $rc.BtnSelNone.Add_Click({ foreach ($i in @($this.Tag.ItemsSource)) { $i.Include = $false }; $this.Tag.Items.Refresh() })
    $rc.BtnApply.Add_Click({
            # Nothing ticked: say so and stay open. Closing here would look like an Apply that did nothing.
            $w2 = [System.Windows.Window]::GetWindow($this)
            if (@(@($w2.FindName('GridPlan').ItemsSource) | Where-Object { $_.Include }).Count -eq 0) {
                $w2.FindName('TxtReviewNote').Text = 'Nothing is ticked, so there is nothing to apply. Tick the changes you want, or choose Cancel.'
                return
            }
            $w2.DialogResult = $true
        })
    if ($items.Count -eq 1) {
        # One change: its note and side effects show without a click. Started from a row and ticked, the keyboard
        # is on Apply, so Enter applies and Esc cancels. A change that starts unticked keeps the keyboard off Apply.
        $rc.GridPlan.SelectedIndex = 0
        if ($quick -and $inc -eq 1 -and $script:Pl.IsAdmin) { $win.Add_ContentRendered({ try { [void]$this.FindName('BtnApply').Focus() } catch { } }) }
    }
    $hi = @($items | Where-Object { $_.Impact -in @('High', 'Medium') -or $_.Action -in @('Restore', 'Replay', 'Inventory') }).Count
    $rc.ChkRestorePoint.IsChecked = ($hi -gt 0)
    return @{ Window = $win; C = $rc; Items = $items; Title = $title; Quick = $quick }
}

function Show-PlReview {
    <#
    .SYNOPSIS
        Opens the review dialog for a plan and starts the apply task when the user approves.
    .PARAMETER Plan
        The plan to review (Title, Items, RecheckIds, and Quick for a change started from one row).
    #>
    param($Plan)
    $quick = [string](Get-PlField $Plan 'Quick' '')
    if (@($Plan.Items).Count -eq 0) {
        $asked = @(@(Get-PlField $Plan 'CheckIds' @()) | Where-Object { $_ })
        if ($quick -and $asked.Count -gt 0) {
            # The row offered a change and the plan found none: the setting changed after the row was read. The row
            # is read again, so it shows what is there now, and the status bar says why nothing opened.
            if ([bool](Get-PlField $Plan 'Ticked' $false)) { [void](Clear-PlTicks -Ids $asked) }
            [void]$script:Ui.PendingJobs.Add(@{ Job = 'Recheck'; Args = @{ CheckIds = $asked }; Status = 'Reading the setting again...' })
            $script:Ui.QuickNote = ('Nothing to change for {0}: it is already in that state. The row was read again.' -f ($asked -join ', '))
            if ($asked.Count -gt 1) { $script:Ui.QuickNote = ('Nothing to change for {0}: they are already in that state. The rows were read again.' -f ($asked -join ', ')) }
            $script:Ui.C.TxtStatus.Text = $script:Ui.QuickNote
            return
        }
        [void](Show-PlMessage -Text 'Nothing to change: the selected settings are already in the requested state, or they have no automatic fix (inventory findings are handled on the Running & persistence tab).' -Title 'Review changes')
        return
    }
    $r = New-PlReviewWindow -Plan $Plan
    $win = $r.Window; $rc = $r.C; $items = @($r.Items); $title = [string]$r.Title
    $win.Owner = $script:Ui.Window
    $ok = $win.ShowDialog()
    if (-not $ok) {
        Write-PlLog ('Review cancelled: ' + $title)
        $script:Ui.C.TxtStatus.Text = 'Review closed: nothing was changed.'
        return
    }
    $chosen = @($items | Where-Object { $_.Include })
    if ($chosen.Count -eq 0) { $script:Ui.C.TxtStatus.Text = 'Nothing was ticked: nothing was changed.'; return }
    $risky = @($chosen | Where-Object { $_.Note -like 'LOCKOUT RISK*' -or $_.Note -like 'LOWERS PROTECTION*' -or $_.Note -like 'ALREADY CONFIGURED*' })
    if ($risky.Count -gt 0) {
        $ans = Show-PlMessage -Text ('{0} selected change(s) could lock you out of this computer, lower its protection, or replace a value someone configured (see each item''s note). Apply them anyway?' -f $risky.Count) -Title 'Confirm risky changes' -Buttons 'YesNo' -Icon 'Warning' -Default 'No'
        if ([string]$ans -ne 'Yes') { $script:Ui.C.TxtStatus.Text = 'Not applied: nothing was changed.'; return }
    }
    $untrusted = @($chosen | Where-Object { -not $_.Trusted -or (Test-PlItemBlocked $_) })
    if ($untrusted.Count -gt 0) {
        $ans = Show-PlMessage -Text ('{0} selected change(s) come from journal entries that failed the integrity or allowlist check. Apply them anyway?' -f $untrusted.Count) -Title 'Untrusted entries' -Buttons 'YesNo' -Icon 'Warning' -Default 'No'
        if ([string]$ans -ne 'Yes') { $script:Ui.C.TxtStatus.Text = 'Not applied: nothing was changed.'; return }
    }
    # The ticks of the plan were decided in the review: what was left unticked there is not ticked any more either.
    if ([bool](Get-PlField $Plan 'Ticked' $false)) { [void](Clear-PlTicks -Ids @(Get-PlField $Plan 'CheckIds' @())) }
    Start-PlJob -Job 'Apply' -JobArgs @{ Items = $items; RestorePoint = [bool]$rc.ChkRestorePoint.IsChecked; Label = $title; RecheckIds = @($Plan.RecheckIds); Quick = $quick } -Status ('Applying {0} change(s)...' -f $chosen.Count)
}
#endregion

#region ---- Actions
function Get-PlUserProfileDir {
    <#
    .SYNOPSIS
        Returns the Profiles folder in the data folder, where saved profiles go.
    #>
    return (Join-Path $script:Pl.DataDir 'Profiles')
}

function ConvertTo-PlProfileRow {
    <#
    .SYNOPSIS
        Builds the profile list row for one profile record, with the last scan's not-passing count.
    .PARAMETER Record
        A profile record from Get-PlProfiles or Read-PlProfileFile.
    #>
    param($Record)
    $st = Get-PlProfileStatus -Profile $Record -Results @($script:Ui.Results)
    $np = 'scan first'
    if (-not $Record.Valid) { $np = 'invalid' }
    elseif ($st.Scanned) { $np = [string]$st.NotPassing; if ($st.OtherMode -gt 0) { $np += (' (+{0} to defaults)' -f $st.OtherMode) } }
    $src = 'Built-in'
    if (-not $Record.BuiltIn) { $src = [System.IO.Path]::GetFileName([string]$Record.Source) }
    $tip = New-Object System.Text.StringBuilder
    [void]$tip.Append([string]$Record.Name + ': ' + [string]$Record.Description)
    if ($Record.Caution) { [void]$tip.Append("`r`n`r`nCaution: " + [string]$Record.Caution) }
    if (-not $Record.Valid) { [void]$tip.Append("`r`n`r`nThis profile cannot be used:`r`n" + (@($Record.Errors) -join "`r`n")) }
    if (-not $Record.BuiltIn) { [void]$tip.Append("`r`n`r`nFile: " + [string]$Record.Source) }
    [void]$tip.Append("`r`n`r`nPreview shows every change and its side effects first; nothing changes until you approve it.")
    return [pscustomobject]@{
        Name = [string]$Record.Name; CheckCount = [int]$Record.CheckCount; NotPassing = $np; SourceText = $src
        Description = [string]$Record.Description; Tip = $tip.ToString(); Record = $Record
    }
}

function Update-PlProfileList {
    <#
    .SYNOPSIS
        Fills the profile list on the Overview tab, keeping the selection, and adds a loaded file if given.
    .PARAMETER Extra
        A profile record loaded from a file outside the profile folders, kept in the list for this session.
    #>
    param($Extra)
    if ($null -eq $script:Ui.ExtraProfiles) { $script:Ui.ExtraProfiles = New-Object System.Collections.ArrayList }
    if ($null -ne $Extra) {
        $dup = @($script:Ui.ExtraProfiles | Where-Object { [string]$_.Source -eq [string]$Extra.Source })
        foreach ($d in $dup) { [void]$script:Ui.ExtraProfiles.Remove($d) }
        [void]$script:Ui.ExtraProfiles.Add($Extra)
    }
    $grid = $script:Ui.C.GridProfiles
    $keep = $null
    if ($null -ne $Extra) { $keep = [string]$Extra.Source + '|' + [string]$Extra.Name }
    elseif ($null -ne $grid.SelectedItem) { $keep = [string]$grid.SelectedItem.Record.Source + '|' + [string]$grid.SelectedItem.Name }
    $records = New-Object System.Collections.Generic.List[object]
    $seen = (New-PlMap)
    foreach ($r in @(Get-PlProfiles) + @($script:Ui.ExtraProfiles)) {
        $k = [string]$r.Source + '|' + [string]$r.Id
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        $records.Add($r)
    }
    $rows = @($records | ForEach-Object { ConvertTo-PlProfileRow -Record $_ })
    $grid.ItemsSource = $rows
    $sel = @($rows | Where-Object { ([string]$_.Record.Source + '|' + [string]$_.Name) -eq $keep }) | Select-Object -First 1
    if ($null -eq $sel -and $rows.Count -gt 0) { $sel = $rows[0] }
    if ($null -ne $sel) { $grid.SelectedItem = $sel }
}

function Start-PlProfilePreview {
    <#
    .SYNOPSIS
        Shows a profile's caution (if any), then plans the profile in the background for the review dialog.
    .PARAMETER Record
        A valid profile record.
    #>
    param($Record)
    if ($script:Ui.Busy) { $script:Ui.C.TxtStatus.Text = $script:PlBusyWhy; return }
    if (-not $Record.Valid) { [void](Show-PlMessage -Text ("This profile cannot be used:`r`n`r`n" + (@($Record.Errors) -join "`r`n")) -Icon 'Warning'); return }
    if ($Record.Caution) {
        $ans = Show-PlMessage -Text ([string]$Record.Caution + "`r`n`r`nBuild the plan?") -Buttons 'YesNo' -Icon 'Warning' -Default 'No'
        if ([string]$ans -ne 'Yes') { return }
    }
    $name = [string]$Record.Name
    Start-PlJob -Job 'PlanProfile' -JobArgs @{ Profile = $Record; Title = ('Profile: ' + $name); Label = ($name + ' profile') } -Status ('Building the ' + $name + ' plan...')
}

#region ---- Rows: details window, context menu, default action
# The lists whose rows open the details window, and the kind of row each holds (77_commands.ps1 has the commands).
$script:PlGridKinds = @{ GridChecks = 'Check'; GridTop = 'Check'; GridToggles = 'Check'; GridInv = 'Inventory'; GridEntries = 'Entry'; GridBatches = 'Batch'; GridDrift = 'Drift' }
$script:PlItemSlots = 6
# Right-click inside a selection of several rows offers what the toolbar buttons do for that selection.
$script:PlBulkMenus = @{
    GridChecks  = @(@{ B = 'BtnHarden'; L = 'Harden the selected checks...' }, @{ B = 'BtnDefault'; L = 'Revert the selected checks to the Windows default...' }, @{ B = 'BtnRecheck'; L = 'Re-check the selected checks' }, @{ B = 'BtnSaveProfile'; L = 'Save the selected checks as a profile...' })
    GridInv     = @(@{ B = 'BtnCopyInv'; L = 'Copy the details of the selected items' })
    GridEntries = @(@{ B = 'BtnRestore'; L = 'Restore the selected changes (undo)...' }, @{ B = 'BtnReplay'; L = 'Replay the selected changes (re-apply)...' }, @{ B = 'BtnJrnExport'; L = 'Export the selected changes...' })
    GridBatches = @(@{ B = 'BtnRestore'; L = 'Restore the selected batches (undo)...' }, @{ B = 'BtnReplay'; L = 'Replay the selected batches (re-apply)...' }, @{ B = 'BtnJrnExport'; L = 'Export the selected batches...' })
}

# The consoles and tools a route may open (the route tables of the catalog and of 77_commands.ps1 name no others;
# tests/item_harness.py checks that).
$script:PlRouteTools = @('services.msc', 'devmgmt.msc', 'taskschd.msc', 'certlm.msc', 'fsmgmt.msc', 'wf.msc', 'secpol.msc', 'gpedit.msc', 'tpm.msc', 'eventvwr.msc', 'taskmgr.exe', 'resmon.exe', 'regedit.exe')

# The Settings pages a route may open that came after Windows 10 1607 (14393), the oldest release Palisade runs on,
# with the first build that has each. An older release opens the start page of Settings instead. The ms-settings
# reference names no versions; the Startup page came with the April 2018 Update, 1803 [INFERENCE].
$script:PlSettingsFirstBuild = @{
    'ms-settings:startupapps' = 17134
}

function Get-PlAbsentRoutes {
    <#
    .SYNOPSIS
        Returns the route targets this PC does not have, each with the sentence that says why.
    .DESCRIPTION
        Read once when the window opens and kept in $script:PlAbsentRoutes, so a command that would open a console
        Home edition leaves out (Local Security Policy, the Group Policy editor), the BitLocker control panel of an
        edition without BitLocker, or a Settings page newer than this release is shown greyed with the reason
        instead of failing when clicked.
    #>
    $out = New-PlMap
    $os = Get-PlOsInfo
    foreach ($t in $script:PlRouteTools) {
        if ($t -notmatch '\.msc$') { continue }
        if (-not (Test-Path -LiteralPath (Get-PlSystemTool $t) -PathType Leaf)) {
            $out[$t] = ('This edition of Windows ({0}) does not have {1}. The explanation says what is changed there; on this edition it is changed in the registry or by device management.' -f [string]$os.EditionId, $t)
        }
    }
    if ([string]$os.Family -eq 'Home') {
        $out['control:Microsoft.BitLockerDriveEncryption'] = ('This edition of Windows ({0}) does not have BitLocker Drive Encryption. Where the hardware allows it, Home edition encrypts the disk with Device encryption in Settings.' -f [string]$os.EditionId)
    }
    foreach ($k in $script:PlSettingsFirstBuild.Keys) {
        $b = [int]$script:PlSettingsFirstBuild[$k]
        if ([int]$os.Build -lt $b) {
            $rel = Get-PlReleaseInfo -Build $b
            $what = 'build ' + $b
            if ($null -ne $rel) { $what = ('{0} (build {1})' -f [string]$rel.Name, $b) }
            $out[$k] = ('This Settings page came with {0}; this PC runs build {1}, where the link opens the start page of Settings.' -f $what, [string]$os.Build)
        }
    }
    return $out
}

function Open-PlDocument {
    <#
    .SYNOPSIS
        Opens a report or another file Palisade wrote, and says what to do when it could not be opened (1.33.0).
    .DESCRIPTION
        An HTML report belongs in the browser, which runs as the person at the desktop without administrator rights.
        A report in the data folder, which only administrators may read, was therefore written and opened, and the
        browser said that there was no such file. That person now gets read access to this one file first
        (Grant-PlFileRead), and the desktop opens it (Open-PlOnDesktop). Text goes to Notepad.
    .PARAMETER Path
        Full path of the file.
    #>
    param([string]$Path)
    $name = [System.IO.Path]::GetFileName($Path)
    if (-not [System.IO.File]::Exists($Path)) { [void](Show-PlMessage -Text ('The file is not there any more: ' + $Path) -Icon 'Warning'); return }
    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
    if (@('.txt', '.log', '.md', '.csv', '.json', '.jsonl') -contains $ext) {
        Start-PlTool -FilePath (Get-PlSystemTool 'notepad.exe') -Arguments ('"' + $Path + '"')
        return
    }
    if (@('.html', '.htm') -notcontains $ext) { [void](Show-PlMessage -Text ('Palisade opens its reports, logs, profiles and change files. It does not open {0}.' -f $name) -Icon 'Warning'); return }
    if (-not $script:Pl.IsAdmin) { Start-Process -FilePath $Path; return }
    $why = ''
    if (Test-PlInDataDir -Path $Path) {
        try {
            $sids = @(Get-PlDesktopUserSids)
            if ($sids.Count -eq 0) { $why = 'nobody is signed in at this desktop' }
            else {
                Grant-PlFileRead -Path $Path -Sids $sids
                Write-PlLog ('{0} may read the report {1} until Palisade starts again, so that a browser can show it.' -f ((@($sids | ForEach-Object { Get-PlSidAccountName -Sid $_ })) -join ', '), $name)
            }
        }
        catch { $why = $_.Exception.GetBaseException().Message }
    }
    if ($why) {
        Write-PlLog ('The report {0} could not be made readable for the browser: {1}' -f $name, $why) 'Warn'
        [void](Show-PlMessage -Text ("The report was written, but your browser may not read it: {0}`r`n`r`nIt is here, and a program run as administrator can open it:`r`n{1}" -f $why, $Path) -Icon 'Warning')
        return
    }
    if (Open-PlOnDesktop -File $Path) {
        $script:Ui.C.TxtStatus.Text = ('Opened {0} in your browser. It may be behind this window.' -f $name)
        return
    }
    [void](Show-PlMessage -Text ("The report was written, but the browser could not be started from here.`r`n`r`nPaste this into the address bar of your browser:`r`n{0}" -f $Path) -Icon 'Warning')
}

function Select-PlFileToOpen {
    <#
    .SYNOPSIS
        Shows the Open dialog of Windows on a folder of Palisade; returns the chosen path or ''.
    .PARAMETER Path
        The folder.
    .PARAMETER Title
        Title of the dialog.
    #>
    param([string]$Path, [string]$Title)
    $dlg = New-Object Microsoft.Win32.OpenFileDialog
    $dlg.Title = $Title
    $dlg.InitialDirectory = $Path
    $dlg.Filter = 'Reports, logs, profiles and change files|*.html;*.txt;*.log;*.md;*.csv;*.json;*.jsonl|All files (*.*)|*.*'
    Add-PlBoxOpen 1
    try { if (-not $dlg.ShowDialog()) { return '' } }
    finally { Add-PlBoxOpen -1 }
    return [string]$dlg.FileName
}

function Open-PlOwnFolder {
    <#
    .SYNOPSIS
        Shows a folder of Palisade's data: in a dialog of Palisade when only administrators may open it, else in File
        Explorer (1.33.0).
    .DESCRIPTION
        File Explorer runs without administrator rights. On a folder it may not open it offers "Continue", which
        gives the account of the user Full Control of the folder and everything in it for good, and with it every
        program of that user: https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/dont-have-permission-access-folder.
        The journal, the profiles and the files an elevated Palisade works with are in there. So the folder is shown
        in the Open dialog of this window, which has the rights to read it, and a file chosen there is opened.
    .PARAMETER Path
        The folder.
    .PARAMETER Title
        Title of the dialog: what is in the folder.
    #>
    param([string]$Path, [string]$Title)
    if (-not $script:Pl.IsAdmin -or -not (Test-PlInDataDir -Path $Path)) {
        Start-PlTool -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -Arguments ('"' + $Path + '"')
        return
    }
    $script:Ui.C.TxtStatus.Text = ('Only administrators may open {0}, so it is shown here and not in File Explorer.' -f $Path)
    $f = Select-PlFileToOpen -Path $Path -Title $Title
    if ($f) { Open-PlDocument -Path $f }
}

function Get-PlSettingsHandlerRefusal {
    <#
    .SYNOPSIS
        Says why a Settings page is not opened from here, or '' when it can be (1.32.0).
    .DESCRIPTION
        A program without administrator rights can register its own command for ms-settings: links under
        HKCU\Software\Classes, and Windows would run that command with the rights of the window that opens the link
        (T1548.002, T1546.001). Windows has no such key there, so any is a reason not to open the link from an
        elevated window. The key is read in the hive of the account this process runs as, which is the one Windows
        uses for it, and not in that of the person whose settings Palisade reads.
    .PARAMETER Hive
        The registry key to look in; the current user of this process when not given (for the tests).
    #>
    param($Hive)
    try {
        if ($null -eq $Hive) { $Hive = [Microsoft.Win32.Registry]::CurrentUser }
        $k = $Hive.OpenSubKey('Software\Classes\ms-settings')
        if ($null -eq $k) { return '' }
        $k.Close()
        return 'The page was not opened: the account Palisade runs as has a command of its own for ms-settings links, in HKCU\Software\Classes\ms-settings. Windows does not set one, and it would run with administrator rights. Look at that key first; the page can be opened from the Start menu.'
    }
    catch { return ('The page was not opened: it could not be checked what ms-settings links start here ({0}). Open it from the Start menu.' -f $_.Exception.Message) }
}

function Start-PlRoute {
    <#
    .SYNOPSIS
        Opens the Windows page, console or folder a route names. Only the fixed forms of the route tables are
        opened, each by absolute path or by a documented URI, and only the consoles and tools listed here.
    .PARAMETER Target
        The route target: ms-settings:<page>, control:<canonical name>, <name>.msc, <name>.exe or sysdir:<folder>.
    #>
    param([string]$Target)
    if (($Target -cmatch '\.(?:msc|exe)$') -and ($script:PlRouteTools -cnotcontains $Target)) { throw "Unknown route '$Target'." }
    Write-PlLog ('Opening ' + $Target)
    if ($Target -cmatch '^ms-settings:[a-z-]+$') {
        $why = ''
        if ($script:Pl.IsAdmin) { $why = Get-PlSettingsHandlerRefusal }
        if ($why) { Write-PlLog $why 'Warn'; [void](Show-PlMessage -Text $why -Icon 'Warning'); return }
        if (-not $script:Pl.IsAdmin) { Start-Process -FilePath $Target; return }
        if (-not (Open-PlOnDesktop -File $Target)) { [void](Show-PlMessage -Text 'The page could not be opened from here. Open Settings from the Start menu; the explanation next to the command says what is changed there.' -Icon 'Warning') }
        return
    }
    if ($Target -cmatch '^control:(Microsoft\.[A-Za-z]+)$') {
        $page = [string]$Matches[1]
        $exe = Get-PlSystemTool 'control.exe'
        if (-not $script:Pl.IsAdmin) { Start-Process -FilePath $exe -ArgumentList @('/name', $page); return }
        # An elevated control.exe looks up how a folder is opened in the registry of the user (T1548.002).
        if (-not (Open-PlOnDesktop -File $exe -Arguments ('/name ' + $page))) { [void](Show-PlMessage -Text 'The page could not be opened from here. Open Control Panel from the Start menu; the explanation next to the command says what is changed there.' -Icon 'Warning') }
        return
    }
    if ($Target -cmatch '^[a-z0-9]+\.msc$') {
        $msc = Get-PlSystemTool $Target
        if (-not (Test-Path -LiteralPath $msc -PathType Leaf)) {
            [void](Show-PlMessage -Text ('This edition of Windows does not have {0} (Home edition leaves some consoles out). The explanation next to the command says what is changed there.' -f $Target) -Icon 'Warning')
            return
        }
        Start-PlTool -FilePath (Get-PlSystemTool 'mmc.exe') -Arguments ('"' + $msc + '"')
        return
    }
    if ($Target -cmatch '^[a-z0-9]+\.exe$') {
        $exe = Get-PlSystemTool $Target
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { $exe = Join-Path $env:SystemRoot $Target }
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { [void](Show-PlMessage -Text ('{0} was not found in the Windows folders.' -f $Target) -Icon 'Warning'); return }
        Start-PlTool -FilePath $exe
        return
    }
    if ($Target -cmatch '^sysdir:([a-z\\]+)$') {
        $dir = Get-PlSystemTool ([string]$Matches[1])
        if (-not (Test-Path -LiteralPath $dir -PathType Container)) { [void](Show-PlMessage -Text ('Not found on disk: ' + $dir) -Icon 'Warning'); return }
        Start-PlTool -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -Arguments ('"' + $dir + '"')
        return
    }
    throw "Unknown route '$Target'."
}

function Open-PlItemLocation {
    <#
    .SYNOPSIS
        Opens the folder of an inventory item's file in File Explorer, with the file selected.
    .PARAMETER Item
        The inventory item.
    #>
    param($Item)
    if ($null -eq $Item) { [void](Show-PlMessage 'Select an item first.'); return }
    if (-not $Item.Path) { [void](Show-PlMessage ('This item is not a file on disk, so there is no folder to open. Where it is: ' + [string]$Item.Location)); return }
    # Path is the text shown; when it holds hidden characters the path as read is kept in Raw.
    $p = [string](Get-PlField (Get-PlField $Item 'Raw') 'Path' $Item.Path)
    if (Test-PlNetworkPath -Path $p) { [void](Show-PlMessage ('This file is on another computer. Opening its folder signs in there with your account, so Palisade does not open it. Where it is: ' + [string]$Item.Path)); return }
    if (Test-PlOnDisk -Path $p) { Start-PlTool -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -Arguments ('/select,"' + $p + '"') }
    elseif (Test-PlOnDisk -Path $p -Container) { Start-PlTool -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -Arguments ('"' + $p + '"') }
    else { [void](Show-PlMessage ('Not found on disk: ' + [string]$Item.Path)) }
}

function Open-PlBatchReport {
    <#
    .SYNOPSIS
        Opens the HTML change report of a batch, writing it first when the batch has none yet.
    .PARAMETER Batch
        The row of the batches list.
    #>
    param($Batch)
    if ($null -eq $Batch) { [void](Show-PlMessage 'Select a batch first.'); return }
    # The batch id of a loaded change file is whatever that file says: only letters and digits reach the file name.
    $short = ([string]$Batch.Batch) -replace '[^0-9A-Za-z]', ''
    if ($short.Length -gt 8) { $short = $short.Substring(0, 8) }
    if (-not $short) { $short = 'batch' }
    # The report written with a change is that of this PC's journal only: a change file may name the same batch
    # with other entries. A view written here before is written again, because its entries may differ too.
    if ([string]$script:Ui.JournalSource -eq [string]$script:Pl.JournalPath) {
        $f = @(Get-ChildItem -LiteralPath $script:Pl.ReportDir -Filter ('changes-*-' + $short + '.html') -ErrorAction SilentlyContinue | Where-Object { $_.Name -match ('^changes-[0-9][0-9-]*-' + $short + '\.html$') } | Select-Object -First 1)
        if ($f.Count -gt 0) { Open-PlDocument -Path $f[0].FullName; return }
    }
    $tmp = Join-Path $script:Pl.ReportDir ('changes-view-' + $short + '.html')
    New-PlChangeReport -Records @($Batch.Records) -Path $tmp -Title 'Palisade change report'
    Open-PlDocument -Path $tmp
}

function Start-PlInvActionPlan {
    <#
    .SYNOPSIS
        Plans one kind of inventory action (by its label) for a set of items, for the review dialog.
    .PARAMETER Label
        Label of the action, for example Disable task.
    .PARAMETER Items
        The inventory items; those without that action are left out.
    #>
    param([string]$Label, [object[]]$Items)
    $acts = @(@($Items) | ForEach-Object { @($_.Actions) | Where-Object { $_.Label -eq $Label } })
    if ($acts.Count -eq 0) { [void](Show-PlMessage 'The selected items do not support that action.'); return }
    Start-PlJob -Job 'PlanActions' -JobArgs @{ Actions = $acts; Source = ('Inventory: ' + $Label); Title = ('Review: ' + $Label); Label = $Label } -Status 'Building plan...'
}

function Select-PlCheckRow {
    <#
    .SYNOPSIS
        Shows a check on the Security settings tab and selects it, clearing the filters when they hide it.
    .PARAMETER Id
        Id of the check.
    #>
    param([string]$Id)
    $c = $script:Ui.C
    $r = @($script:Ui.Results | Where-Object { [string]$_.Id -eq $Id }) | Select-Object -First 1
    if ($null -eq $r) { [void](Show-PlMessage ('{0} is not in the last scan. Scan first.' -f $Id)); return }
    if (-not (Test-PlCheckFilter -Item $r)) {
        $c.TxtCheckSearch.Text = ''
        $c.CmbCat.SelectedIndex = 0
        $c.CmbStatus.SelectedIndex = 0
        $c.ChkChanged.IsChecked = $false
        if ($null -ne $script:Ui.OtherIds -and $script:Ui.OtherIds.ContainsKey([string]$r.Id)) { $c.ChkOtherWin.IsChecked = $true }
        if ($null -ne $script:Ui.CheckSearchTimer) { $script:Ui.CheckSearchTimer.Stop() }
        if ($null -ne $script:Ui.CheckView) { $script:Ui.CheckView.Refresh() }
    }
    $c.Tabs.SelectedIndex = 1
    if ((Select-PlGridRows -Grid $c.GridChecks -Rows @($r)) -eq 0) { [void](Show-PlMessage ('{0} could not be shown on the Security settings tab.' -f $Id)); return }
    $c.TxtStatus.Text = ('Selected {0} on the Security settings tab.' -f $Id)
}

function Show-PlFindingItems {
    <#
    .SYNOPSIS
        Shows the inventory items a finding flagged: the Running & persistence tab comes to the front listing those
        items, and they are selected with the keyboard on the first.
    .DESCRIPTION
        The items are found first, by the check id each flagged item carries. Only when there are some are the
        filters reset and the search box set to the check id; with none, the window stays where it is and says
        so, because arriving on an empty list reads as a command that did nothing.
    .PARAMETER CheckId
        Id of the inventory check.
    #>
    param([string]$CheckId)
    $c = $script:Ui.C
    if (@($script:Ui.Inventory).Count -eq 0) { [void](Show-PlMessage 'There is no inventory to show: the last scan skipped it. Untick "Settings only (skip inventory)" and scan again.'); return }
    $hits = @(@($script:Ui.Inventory) | Where-Object { $null -ne $_ -and @($_.Findings) -contains $CheckId })
    if ($hits.Count -eq 0) {
        [void](Show-PlMessage ('No item of the inventory is flagged by {0} now. If its status still says otherwise, use Check again on it.' -f $CheckId))
        return
    }
    $c.ChkNonDefault.IsChecked = $false
    $c.ChkFlagged.IsChecked = $false
    $c.CmbKind.SelectedIndex = 0
    $c.TxtInvSearch.Text = $CheckId
    # The refresh below is the one that counts; the search box's own delayed refresh would only repeat it.
    if ($null -ne $script:Ui.InvSearchTimer) { $script:Ui.InvSearchTimer.Stop() }
    if ($null -ne $script:Ui.InvView) { $script:Ui.InvView.Refresh() }
    $c.Tabs.SelectedIndex = 3
    $n = Select-PlGridRows -Grid $c.GridInv -Rows $hits
    if ($n -eq 0) { [void](Show-PlMessage ('The {0} item(s) flagged by {1} could not be listed. The Log tab may say why.' -f $hits.Count, $CheckId)); return }
    $c.TxtStatus.Text = ('Showing the {0} item(s) flagged by {1}, selected. Clear the search box to see everything again.' -f $n, $CheckId)
}

function Show-PlCategory {
    <#
    .SYNOPSIS
        Lists one category of checks on the Security settings tab, with its first row selected.
    .PARAMETER Name
        Category name as shown in the By category list.
    #>
    param([string]$Name)
    $c = $script:Ui.C
    if (@($c.CmbCat.ItemsSource) -notcontains $Name) { [void](Show-PlMessage ('The category {0} is not in the Category box of the Security settings tab.' -f $Name)); return }
    $c.TxtCheckSearch.Text = ''
    $c.CmbStatus.SelectedIndex = 0
    $c.ChkChanged.IsChecked = $false
    $c.CmbCat.SelectedItem = $Name
    if ($null -ne $script:Ui.CheckSearchTimer) { $script:Ui.CheckSearchTimer.Stop() }
    if ($null -ne $script:Ui.CheckView) { $script:Ui.CheckView.Refresh() }
    $c.Tabs.SelectedIndex = 1
    $shown = [int]$c.GridChecks.Items.Count
    if ($shown -gt 0) { [void](Select-PlGridRows -Grid $c.GridChecks -Rows @($c.GridChecks.Items[0])) }
    $c.TxtStatus.Text = ('Showing the {0} check(s) of {1}. Set Category back to All categories to see everything again.' -f $shown, $Name)
}

function Get-PlRowFromEvent {
    <#
    .SYNOPSIS
        Returns the grid row a mouse event happened on, or $null when it was on a header, a scroll bar or empty
        space.
    .PARAMETER EventArgs
        The WPF event arguments.
    .PARAMETER ThroughButtons
        Also accept a click on a button or check box inside the row (a right-click); without it such a click is
        not a click on the row (a double-click on a tick box is two clicks of the box, not an open).
    #>
    param($EventArgs, [switch]$ThroughButtons)
    $d = $EventArgs.OriginalSource
    $hops = 0
    while ($null -ne $d -and $hops -lt 64) {
        $hops++
        if ($d -is [System.Windows.Controls.DataGridRow]) { return $d }
        if (-not $ThroughButtons -and $d -is [System.Windows.Controls.Primitives.ButtonBase]) { return $null }
        if ($d -is [System.Windows.Media.Visual]) { $d = [System.Windows.Media.VisualTreeHelper]::GetParent($d) }
        elseif ($d -is [System.Windows.FrameworkContentElement]) { $d = $d.Parent }
        else { return $null }
    }
    return $null
}

function Get-PlFocusRow {
    <#
    .SYNOPSIS
        Returns the row the keyboard is on in a list: the current row when it is selected, else the selected row.
    .PARAMETER Grid
        The list.
    #>
    param($Grid)
    $r = $Grid.CurrentItem
    if ($null -eq $r -or -not $Grid.SelectedItems.Contains($r)) { $r = $Grid.SelectedItem }
    return $r
}

function Get-PlItemContext {
    <#
    .SYNOPSIS
        Says what a row of a list is for the details window: its kind, the row to show (a Quick hardening switch
        is shown as its check) and the list it came from.
    .PARAMETER GridName
        Name of the list.
    .PARAMETER Row
        The row.
    #>
    param([string]$GridName, $Row)
    $kind = [string]$script:PlGridKinds[$GridName]
    if (-not $kind -or $null -eq $Row) { return $null }
    $from = 'Checks'
    if ($GridName -eq 'GridTop') { $from = 'Top' }
    if ($GridName -eq 'GridToggles') {
        $from = 'Toggles'
        $id = [string]$Row.CheckId
        $Row = @($script:Ui.Results | Where-Object { [string]$_.Id -eq $id }) | Select-Object -First 1
        if ($null -eq $Row) { return $null }
    }
    return @{ Kind = $kind; Row = $Row; From = $from }
}

function Get-PlItemView {
    <#
    .SYNOPSIS
        Builds what the details window shows of a row: title, a line under it, three facts and the detail text.
    .PARAMETER Kind
        Check, Inventory, Entry, Batch or Drift.
    .PARAMETER Row
        The row.
    #>
    param([string]$Kind, $Row)
    $facts = New-Object System.Collections.Generic.List[object]
    $title = ''; $sub = ''; $detail = ''
    if ($Kind -eq 'Check') {
        $title = ('{0}  {1}' -f $Row.Id, $Row.Title)
        $sub = ('{0} | Status {1} | Severity {2}' -f $Row.CategoryName, $Row.Status, $Row.Severity)
        $facts.Add(@{ K = 'Now'; V = [string]$Row.Current })
        $facts.Add(@{ K = 'Recommended'; V = [string]$Row.Recommended })
        $facts.Add(@{ K = 'Windows default'; V = ('{0}   (now compared with the default: {1})' -f $Row.Default, $Row.DefaultState) })
        $detail = Get-PlCheckDetailText -R $Row
    }
    elseif ($Kind -eq 'Inventory') {
        $title = ('{0}: {1}' -f $Row.Kind, $Row.Name)
        $sub = ('Severity {0} | Origin {1} | Signer: {2}' -f $Row.Severity, $Row.Origin, $Row.Publisher)
        $facts.Add(@{ K = 'State'; V = [string]$Row.State })
        $facts.Add(@{ K = 'Path'; V = [string]$Row.Path })
        $facts.Add(@{ K = 'Why flagged'; V = [string]$Row.Reasons })
        $detail = Get-PlInvDetailText -I $Row
    }
    elseif ($Kind -eq 'Entry') {
        $title = ('{0}: {1}' -f $Row.Action, $Row.Location)
        $sub = ('{0} UTC | Check {1} | Result {2} | Can be restored: {3} | Passed the integrity check: {4}' -f $Row.Time, $Row.CheckId, $Row.Result, $Row.Reversible, $Row.Trusted)
        $facts.Add(@{ K = 'Before'; V = [string]$Row.Before })
        $facts.Add(@{ K = 'After'; V = [string]$Row.After })
        $facts.Add(@{ K = 'Read back'; V = [string]$Row.ReadBack })
        $e = Get-PlField (Get-PlField $Row 'Record') 'Entry'
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($f in @('title', 'source', 'message', 'computer', 'user', 'batch', 'id')) {
            $v = ConvertTo-PlVisibleText -Text ([string](Get-PlField $e $f '')) -KeepLines
            if ($v) { $lines.Add(('{0}: {1}' -f $f, (Format-PlDetailLines -Text $v))) }
        }
        $detail = ($lines -join "`r`n")
    }
    elseif ($Kind -eq 'Batch') {
        $title = ('{0}: {1}' -f $Row.Action, $Row.Source)
        $sub = ('{0} UTC | {1} | {2}' -f $Row.Time, $Row.Computer, $Row.User)
        # Count is a column of the batch row here, read by name so it cannot be taken for a collection's size.
        $facts.Add(@{ K = 'Changes'; V = ('{0} ({1} applied, {2} not effective, {3} failed)' -f (Get-PlField $Row 'Count' 0), $Row.Applied, $Row.NotEffective, $Row.Failed) })
        $facts.Add(@{ K = 'Integrity check'; V = $(if ([bool]$Row.Trusted) { 'passed' } else { 'FAILED: its entries start unticked in a review' }) })
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($er in @(Get-PlEntryRows -Records @($Row.Records) | Select-Object -First 300)) { $lines.Add(('{0,-12} {1}: {2}  ->  {3}' -f $er.Result, $er.Location, (Format-PlDetailLines -Text ([string]$er.Before)), (Format-PlDetailLines -Text ([string]$er.After)))) }
        $detail = ($lines -join "`r`n")
    }
    elseif ($Kind -eq 'Drift') {
        $title = [string]$Row.Setting
        $sub = ('{0} | {1}' -f $Row.Change, $Row.Area)
        $facts.Add(@{ K = 'Reference'; V = [string]$Row.Reference })
        $facts.Add(@{ K = 'This computer'; V = [string]$Row.Current })
        $facts.Add(@{ K = 'Check'; V = [string]$Row.CheckId })
        $detail = 'A difference between this computer and the reference snapshot. When a check of Palisade writes this setting, its window has the commands; otherwise the setting is changed where it lives.'
    }
    return @{ Title = $title; Sub = $sub; Facts = $facts.ToArray(); Detail = $detail }
}

function New-PlItemWindow {
    <#
    .SYNOPSIS
        Builds the details window of a row, filled and wired but not shown: what the row is, its state, and its
        commands, each with what it writes or the reason it cannot run.
    .DESCRIPTION
        Separate from showing it, so a test can build the window for a row and look at what it holds. Choosing a
        command stores it in the window state (ItemChoice) and closes the dialog; nothing here runs a command.
    .PARAMETER Kind
        Check, Inventory, Entry, Batch or Drift.
    .PARAMETER Row
        The row.
    .PARAMETER From
        For a check: the list the row was opened from.
    #>
    param([string]$Kind, $Row, [string]$From = 'Checks')
    $cmds = @(Get-PlRowCommands -Kind $Kind -Row $Row -IsAdmin ([bool]$script:Pl.IsAdmin) -Busy ([bool]$script:Ui.Busy) -From $From)
    $view = Get-PlItemView -Kind $Kind -Row $Row
    $w = New-PlWindow -Xaml $script:PlItemXaml -Dialog
    $win = $w.Window; $ic = $w.C
    $ic.TxtItemTitle.Text = [string]$view.Title
    $ic.TxtItemSub.Text = [string]$view.Sub
    $text = New-Object System.Text.StringBuilder
    # The copied text: a line break inside a value gets a gutter, so no line of a value can pass for a new field
    # (or, pasted into a spreadsheet, start a cell with "=").
    [void]$text.AppendLine((Format-PlDetailLines -Text ([string]$view.Title))).AppendLine((Format-PlDetailLines -Text ([string]$view.Sub)))
    $facts = @($view.Facts)
    for ($n = 1; $n -le 3; $n++) {
        if ($n -gt $facts.Count) { continue }
        $ic[('TxtItemK' + $n)].Text = [string]$facts[$n - 1].K
        $ic[('TxtItemV' + $n)].Text = [string]$facts[$n - 1].V
        [void]$text.AppendLine(('{0}: {1}' -f $facts[$n - 1].K, (Format-PlDetailLines -Text ([string]$facts[$n - 1].V))))
    }
    [void]$text.AppendLine('').AppendLine('WHAT YOU CAN DO')
    for ($n = 1; $n -le $script:PlItemSlots; $n++) {
        if ($n -gt $cmds.Count) { continue }
        $cmd = $cmds[$n - 1]
        $btn = $ic[('BtnItemAct' + $n)]
        $say = [string]$cmd.Explain
        if (-not $cmd.Enabled) {
            if ([string]$cmd.Tier -eq 'None') { $say = [string]$cmd.Why } else { $say = 'Not available now: ' + [string]$cmd.Why }
        }
        $ic[('TxtItemIcon' + $n)].Text = [string][char][Convert]::ToInt32([string]$cmd.Icon, 16)
        $ic[('TxtItemLabel' + $n)].Text = [string]$cmd.Label
        $btn.Tag = $cmd
        $btn.IsEnabled = [bool]$cmd.Enabled
        $btn.ToolTip = $say
        [System.Windows.Automation.AutomationProperties]::SetName($btn, [string]$cmd.Label)
        [System.Windows.Automation.AutomationProperties]::SetHelpText($btn, $say)
        $btn.Visibility = [System.Windows.Visibility]::Visible
        $ic[('TxtItemWhy' + $n)].Text = $say
        $ic[('TxtItemWhy' + $n)].Visibility = [System.Windows.Visibility]::Visible
        [void]$text.AppendLine(('  {0}: {1}' -f $cmd.Label, $say))
    }
    $ic.TxtItemDetail.Text = [string]$view.Detail
    [void]$text.AppendLine('').AppendLine([string]$view.Detail)
    $hint = 'Close changes nothing. A command with "..." opens a review first; nothing is written until you click Apply there.'
    if ($script:Ui.Busy) { $hint = 'A task is running, so commands that need it are unavailable. Close this window and open it again when the task has finished.' }
    elseif (-not $script:Pl.IsAdmin) { $hint = 'Not running as administrator: commands can be previewed here, and applied after Restart as administrator.' }
    if ($cmds.Count -gt $script:PlItemSlots) { $hint = ('{0} more command(s) are in the right-click menu of the row. ' -f ($cmds.Count - $script:PlItemSlots)) + $hint }
    $ic.TxtItemHint.Text = $hint
    $script:Ui.ItemText = $text.ToString()
    # One handler for the command slots: the command is the button's Tag, and choosing it closes the window.
    $win.AddHandler([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent, [System.Windows.RoutedEventHandler]{
            param($sender, $e)
            try {
                $b = $e.OriginalSource
                if ($b -is [System.Windows.Controls.Button] -and [string]$b.Name -like 'BtnItemAct*' -and $null -ne $b.Tag) {
                    $script:Ui.ItemChoice = $b.Tag
                    $sender.DialogResult = $true
                }
            }
            catch { Show-PlError $_ }
        })
    $ic.BtnItemCopy.Add_Click({
            # Tabs would split a value over spreadsheet cells when pasted.
            try {
                if ($script:Ui.ItemText) {
                    Set-PlClipboard -Text (([string]$script:Ui.ItemText).Replace("`t", '    '))
                    [System.Windows.Window]::GetWindow($this).FindName('TxtItemHint').Text = 'Copied to the clipboard.'
                }
            }
            catch { Show-PlError $_ }
        })
    $win.Add_ContentRendered({ try { [void]$this.FindName('BtnItemClose').Focus() } catch { } })
    return @{ Window = $win; C = $ic; Commands = $cmds }
}

function Show-PlItemWindow {
    <#
    .SYNOPSIS
        Opens the details window of a row and, when a command was chosen there, runs it after the window has
        closed.
    .DESCRIPTION
        The default button is Close, so Enter on a row followed by Enter changes nothing. Nothing here writes to
        the system: a command that changes something starts the same plan-and-review task as the toolbar.
    .PARAMETER Kind
        Check, Inventory, Entry, Batch or Drift.
    .PARAMETER Row
        The row.
    .PARAMETER From
        For a check: the list the row was opened from.
    #>
    param([string]$Kind, $Row, [string]$From = 'Checks')
    if ($script:Ui.ItemOpen -or $null -eq $Row) { return }
    $w = New-PlItemWindow -Kind $Kind -Row $Row -From $From
    $w.Window.Owner = $script:Ui.Window
    $script:Ui.ItemChoice = $null
    $script:Ui.ItemOpen = $true
    $ok = $false
    try { $ok = [bool]$w.Window.ShowDialog() }
    finally { $script:Ui.ItemOpen = $false }
    $choice = $script:Ui.ItemChoice
    $script:Ui.ItemChoice = $null
    if ($ok -and $null -ne $choice) { Invoke-PlItemCommand -Command $choice -Row $Row }
}

function New-PlAboutWindow {
    <#
    .SYNOPSIS
        Builds the About window, filled and wired but not shown: what this copy is, where its data is, the
        everyday command lines and the notices.
    .DESCRIPTION
        Separate from showing it, so a test can build the window and look at what it holds. The window only
        shows text and copies it; nothing in it changes anything.
    #>
    $info = Get-PlAboutInfo
    $w = New-PlWindow -Xaml $script:PlAboutXaml -Dialog
    $win = $w.Window; $ac = $w.C
    $ac.TxtAboutSub.Text = ('Version {0}, {1}' -f $info.Version, $info.Build)
    # As the About box of the AIP Linux Control Panel: the copyright in bold, the license under it. Then where to
    # send bugs, feedback, comments and questions.
    $ac.TxtAboutCopyright.Text = ('Copyright {0} {1} {2}' -f [char]0xA9, $script:PlCopyrightYear, $script:PlCompany)
    $ac.TxtAboutLicense.Text = ('Released under the ' + $script:PlLicense)
    $ac.TxtAboutFeedback.Text = $script:PlFeedback
    $script:Ui.AboutText = [string](Get-PlAboutText -Info $info)
    $ac.TxtAbout.Text = $script:Ui.AboutText
    $ac.BtnAboutCopy.Add_Click({
            try {
                if ($script:Ui.AboutText) {
                    Set-PlClipboard -Text ([string]$script:Ui.AboutText)
                    $sub = [System.Windows.Window]::GetWindow($this).FindName('TxtAboutSub')
                    if ([string]$sub.Text -notlike '*Copied to the clipboard.') { $sub.Text = [string]$sub.Text + '  Copied to the clipboard.' }
                }
            }
            catch { Show-PlError $_ }
        })
    $win.Add_ContentRendered({ try { [void]$this.FindName('BtnAboutClose').Focus() } catch { } })
    return @{ Window = $win; C = $ac; Info = $info }
}

function Show-PlAboutWindow {
    <#
    .SYNOPSIS
        Opens the About window over the main window and waits until it is closed.
    #>
    if ($script:Ui.AboutOpen) { return }
    $w = New-PlAboutWindow
    $w.Window.Owner = $script:Ui.Window
    $script:Ui.AboutOpen = $true
    try { [void]$w.Window.ShowDialog() }
    finally { $script:Ui.AboutOpen = $false }
}

function Get-PlReportFormatBoxes {
    <#
    .SYNOPSIS
        Returns the format tick boxes of the Export report window with the format each stands for.
    #>
    return @(
        [pscustomobject]@{ Box = 'ChkReportHtml'; Format = 'Html' }
        [pscustomobject]@{ Box = 'ChkReportMd'; Format = 'Markdown' }
        [pscustomobject]@{ Box = 'ChkReportTxt'; Format = 'Text' }
        [pscustomobject]@{ Box = 'ChkReportCsv'; Format = 'Csv' }
        [pscustomobject]@{ Box = 'ChkReportJson'; Format = 'Json' }
    )
}

function Get-PlReportWindowChoice {
    <#
    .SYNOPSIS
        Reads the choices of the Export report window: the formats, and the parts or the full report.
    .DESCRIPTION
        Error says what is missing (no format, or no part when the full report is unticked); Scope is from
        Resolve-PlReportScope when there is no error.
    .PARAMETER C
        The named controls of the window.
    #>
    param($C)
    $fmts = New-Object System.Collections.Generic.List[string]
    foreach ($f in @(Get-PlReportFormatBoxes)) { if ([bool]$C[$f.Box].IsChecked) { $fmts.Add($f.Format) } }
    $full = [bool]$C.ChkReportFull.IsChecked
    $names = New-Object System.Collections.Generic.List[string]
    if (-not $full) {
        foreach ($panel in @($C.PnlReportChecks, $C.PnlReportInv)) {
            foreach ($b in @($panel.Children)) { if ([bool]$b.IsChecked -and [bool]$b.IsEnabled -and $null -ne $b.Tag) { $names.Add([string]$b.Tag.Id) } }
        }
    }
    $err = ''
    if ($fmts.Count -eq 0) { $err = 'Tick at least one format.' }
    elseif (-not $full -and $names.Count -eq 0) { $err = 'Tick at least one part, or the full report.' }
    $scope = $null
    if (-not $err) { $scope = Resolve-PlReportScope -Names $names.ToArray() }
    return [pscustomobject]@{ Formats = $fmts.ToArray(); Full = $full; Names = $names.ToArray(); Open = [bool]$C.ChkReportOpen.IsChecked; Scope = $scope; Error = $err }
}

function Update-PlReportWindowState {
    <#
    .SYNOPSIS
        Enables the part boxes only when the full report is unticked, and says in the hint line what Save
        would write.
    .PARAMETER C
        The named controls of the window.
    #>
    param($C)
    $full = [bool]$C.ChkReportFull.IsChecked
    $C.GrdReportParts.IsEnabled = (-not $full)
    $C.BtnReportAll.IsEnabled = (-not $full)
    $C.BtnReportNone.IsEnabled = (-not $full)
    $ch = Get-PlReportWindowChoice -C $C
    if ($ch.Error) { $C.TxtReportHint.Text = $ch.Error; $C.BtnReportSave.IsEnabled = $false; return }
    $C.BtnReportSave.IsEnabled = $true
    $what = 'The full report'
    if (-not $ch.Full) { $what = ('{0} part(s)' -f @($ch.Names).Count) }
    $C.TxtReportHint.Text = ('{0}, as {1}.' -f $what, (@($ch.Formats) -join ', '))
}

function New-PlReportWindow {
    <#
    .SYNOPSIS
        Builds the Export report window for a scan, filled and wired but not shown.
    .DESCRIPTION
        Separate from showing it, so a test can build it, tick boxes and read the choice. A part the scan does
        not hold (a category it did not check, the inventory of a scan without it) is shown but cannot be
        ticked. The choices start as they were left the last time in this session: the full report, as HTML,
        CSV and JSON, opened when written, the first time.
    .PARAMETER Scan
        The scan to report.
    #>
    param($Scan)
    $w = New-PlWindow -Xaml $script:PlReportXaml -Dialog
    $win = $w.Window; $rc = $w.C
    $results = @($Scan.Results | Where-Object { $null -ne $_ })
    $inv = @($Scan.Inventory | Where-Object { $null -ne $_ })
    $invNote = ''
    if ($null -eq $Scan.Inventory) { $invNote = ' The inventory was not part of this scan.' }
    $rc.TxtReportSub.Text = ('The scan of {0:yyyy-MM-dd HH:mm}: {1} checks and {2} inventory items.{3}' -f [datetime]$Scan.Started, $results.Count, $inv.Count, $invNote)
    $last = $script:Ui.ReportLast
    $counts = (New-PlMap)
    foreach ($r in $results) { $k = 'Checks|' + [string]$r.Category; $counts[$k] = 1 + [int]$counts[$k] }
    foreach ($i in $inv) { $k = 'Inventory|' + [string](Get-PlField $i 'Collector' ''); $counts[$k] = 1 + [int]$counts[$k] }
    foreach ($p in @(Get-PlReportParts)) {
        $n = [int]$counts[$p.Group + '|' + $p.Id]
        $cb = New-Object System.Windows.Controls.CheckBox
        $cb.Tag = $p
        $cb.Margin = (New-Object System.Windows.Thickness(0, 2, 0, 2))
        $unit = 'checks'; if ($p.Group -eq 'Inventory') { $unit = 'items'; if ($p.Id -eq 'AuditPolicy') { $unit = 'subcategories' } }
        if ($p.Group -eq 'Checks') { $label = ('{0}  {1} ({2} {3})' -f $p.Id, $p.Name, $n, $unit) }
        else { $label = ('{0} ({1} {2})' -f $p.Name, $n, $unit) }
        $cb.Content = $label
        [System.Windows.Automation.AutomationProperties]::SetName($cb, $label)
        $held = ($n -gt 0 -or ($p.Group -eq 'Inventory' -and $null -ne $Scan.Inventory))
        if (-not $held) { $cb.IsEnabled = $false; $cb.ToolTip = 'The last scan did not read this part.' }
        if ($null -ne $last -and $held) { $cb.IsChecked = (@($last.Names) -contains [string]$p.Id) }
        if ($p.Group -eq 'Checks') { [void]$rc.PnlReportChecks.Children.Add($cb) } else { [void]$rc.PnlReportInv.Children.Add($cb) }
        $cb.Add_Click({ try { Update-PlReportWindowState -C $script:Ui.ReportC } catch { Show-PlError $_ } })
    }
    if ($null -eq $last) {
        $rc.ChkReportFull.IsChecked = $true
        $rc.ChkReportOpen.IsChecked = $true
        foreach ($f in @(Get-PlReportFormatBoxes)) { $rc[$f.Box].IsChecked = ($script:PlReportDefaultFormats -contains $f.Format) }
    }
    else {
        $rc.ChkReportFull.IsChecked = [bool]$last.Full
        $rc.ChkReportOpen.IsChecked = [bool]$last.Open
        foreach ($f in @(Get-PlReportFormatBoxes)) { $rc[$f.Box].IsChecked = (@($last.Formats) -contains $f.Format) }
    }
    $script:Ui.ReportC = $rc
    foreach ($n in @('ChkReportFull', 'ChkReportHtml', 'ChkReportMd', 'ChkReportTxt', 'ChkReportCsv', 'ChkReportJson', 'ChkReportOpen')) {
        $rc[$n].Add_Click({ try { Update-PlReportWindowState -C $script:Ui.ReportC } catch { Show-PlError $_ } })
    }
    $rc.BtnReportAll.Add_Click({
            try {
                foreach ($panel in @($script:Ui.ReportC.PnlReportChecks, $script:Ui.ReportC.PnlReportInv)) { foreach ($b in @($panel.Children)) { if ($b.IsEnabled) { $b.IsChecked = $true } } }
                Update-PlReportWindowState -C $script:Ui.ReportC
            }
            catch { Show-PlError $_ }
        })
    $rc.BtnReportNone.Add_Click({
            try {
                foreach ($panel in @($script:Ui.ReportC.PnlReportChecks, $script:Ui.ReportC.PnlReportInv)) { foreach ($b in @($panel.Children)) { $b.IsChecked = $false } }
                Update-PlReportWindowState -C $script:Ui.ReportC
            }
            catch { Show-PlError $_ }
        })
    $rc.BtnReportSave.Add_Click({
            try {
                $ch = Get-PlReportWindowChoice -C $script:Ui.ReportC
                if ($ch.Error) { $script:Ui.ReportC.TxtReportHint.Text = $ch.Error; return }
                $script:Ui.ReportLast = $ch
                $ext = $script:PlReportFormats[[string]$ch.Formats[0]]
                $dlg = New-Object Microsoft.Win32.SaveFileDialog
                $dlg.Title = 'Save the report as'
                $dlg.Filter = ('Palisade report (*{0})|*{0}' -f $ext)
                $dlg.FileName = ('Palisade-{0}-{1}{2}' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmm'), $ext)
                $dlg.InitialDirectory = $script:Pl.ReportDir
                $win = [System.Windows.Window]::GetWindow($this)
                if (-not $dlg.ShowDialog($win)) { return }
                $base = [System.IO.Path]::ChangeExtension($dlg.FileName, $null).TrimEnd('.')
                $all = @(foreach ($f in @($ch.Formats)) {
                        $base + $script:PlReportFormats[[string]$f]
                        if ([string]$f -eq 'Csv') { $base + '-inventory.csv'; $base + '-auditpolicy.csv' }
                    })
                if (-not (Confirm-PlOverwrite -Paths $all -Chosen $dlg.FileName)) { return }
                $script:Ui.ReportBase = $base
                $win.DialogResult = $true
            }
            catch { Show-PlError $_ }
        })
    Update-PlReportWindowState -C $rc
    $win.Add_ContentRendered({ try { [void]$this.FindName('BtnReportSave').Focus() } catch { } })
    return @{ Window = $win; C = $rc }
}

function Confirm-PlOverwrite {
    <#
    .SYNOPSIS
        Asks before files are replaced that the Save dialog did not ask about; returns $true to go on (1.32.0).
    .DESCRIPTION
        One export writes several files next to each other, and the dialog of Windows asks about the one that was
        chosen in it. Without files to replace nothing is asked.
    .PARAMETER Paths
        The files the export writes.
    .PARAMETER Chosen
        The file chosen in the dialog.
    #>
    param([string[]]$Paths, [string]$Chosen)
    $there = @($Paths | Where-Object { $_ -and -not [string]::Equals($_, $Chosen, [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $_ -PathType Leaf) } | ForEach-Object { [System.IO.Path]::GetFileName($_) })
    if ($there.Count -eq 0) { return $true }
    $ans = Show-PlMessage -Text ("These files next to it are replaced as well:`r`n`r`n" + ($there -join "`r`n") + "`r`n`r`nGo on?") -Title 'Replace files' -Buttons 'YesNo' -Icon 'Warning' -Default 'No'
    return ([string]$ans -eq 'Yes')
}

function Get-PlReportToOpen {
    <#
    .SYNOPSIS
        Returns which file of a written report to open: the HTML report, else the text report, else the
        Markdown report, else the first file written.
    .PARAMETER Paths
        The files written, from Export-PlReport.
    #>
    param([string[]]$Paths)
    foreach ($ext in @('.html', '.txt', '.md')) {
        foreach ($p in @($Paths)) { if ([string]$p -and [System.IO.Path]::GetExtension([string]$p) -eq $ext) { return [string]$p } }
    }
    foreach ($p in @($Paths)) { if ([string]$p) { return [string]$p } }
    return ''
}

function Show-PlReportWindow {
    <#
    .SYNOPSIS
        Asks for the parts and formats of a report of the last scan, then writes it and opens it when asked.
    #>
    if ($script:Ui.ReportOpen -or $null -eq $script:Ui.LastScan) { return }
    $w = New-PlReportWindow -Scan $script:Ui.LastScan
    $w.Window.Owner = $script:Ui.Window
    $script:Ui.ReportBase = ''
    $script:Ui.ReportOpen = $true
    $ok = $false
    try { $ok = [bool]$w.Window.ShowDialog() }
    finally { $script:Ui.ReportOpen = $false; $script:Ui.ReportC = $null }
    $ch = $script:Ui.ReportLast
    if (-not $ok -or -not $script:Ui.ReportBase -or $null -eq $ch) { return }
    $written = @(Export-PlReport -Scan $script:Ui.LastScan -BasePath $script:Ui.ReportBase -Formats $ch.Formats -Scope $ch.Scope)
    Write-PlLog ('Report exported ({0}): {1}' -f $ch.Scope.Label, ($written -join ', '))
    $script:Ui.C.TxtStatus.Text = ('Report written: ' + (@($written | ForEach-Object { [System.IO.Path]::GetFileName($_) }) -join ', '))
    if ($ch.Open) {
        $open = Get-PlReportToOpen -Paths $written
        $ext = [System.IO.Path]::GetExtension($open)
        # Data for another program: File Explorer shows the file, unless it is in the folder Explorer may not open.
        if (@('.html', '.txt', '.md') -contains $ext) { Open-PlDocument -Path $open }
        elseif ($open -and -not ($script:Pl.IsAdmin -and (Test-PlInDataDir -Path $open))) { Start-PlTool -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -Arguments ('/select,"' + $open + '"') }
    }
}

function Invoke-PlItemCommand {
    <#
    .SYNOPSIS
        Runs one command of a row: starts the plan for a change (the review follows), reads a check again, opens
        a Windows page, or shows the row somewhere else in the window.
    .DESCRIPTION
        A change started here belongs to one row, so it is planned as a quick change (the Quick argument of the
        job): when it has been applied without a problem the window stays where it is, the row is read again in
        place and the status bar says what was done, instead of a summary box and a jump to the Changes tab.
        A command this function does not know is an error, never a click that does nothing: tools/pslint.py
        holds every command id of 77_commands.ps1 against the branches below.
    .PARAMETER Command
        The command, from Get-PlRowCommands.
    .PARAMETER Row
        The row.
    #>
    param($Command, $Row)
    if ($null -eq $Command) { return }
    if (-not $Command.Enabled) {
        $script:Ui.C.TxtStatus.Text = ('Not available now: ' + [string]$Command.Why)
        return
    }
    $id = [string]$Command.Id
    $a = $Command.Arg
    if ($id -eq 'Harden') {
        Start-PlJob -Job 'PlanChecks' -JobArgs @{ CheckIds = @([string]$a.CheckId); Mode = 'Recommended'; Source = 'Harden selected'; Title = ('Set to the recommended value: ' + [string]$a.CheckId); Label = ('Harden ' + [string]$a.CheckId); Quick = [string]$a.CheckId } -Status 'Building plan...'
    }
    elseif ($id -eq 'Default') {
        Start-PlJob -Job 'PlanChecks' -JobArgs @{ CheckIds = @([string]$a.CheckId); Mode = 'Default'; Source = 'Revert to Windows default'; Title = ('Set to the Windows default: ' + [string]$a.CheckId); Label = ('Default ' + [string]$a.CheckId); Quick = [string]$a.CheckId } -Status 'Building plan...'
    }
    elseif ($id -eq 'Off') {
        Start-PlJob -Job 'PlanChecks' -JobArgs @{ CheckIds = @([string]$a.CheckId); Mode = 'Off'; Source = 'Switch off'; Title = ('Switch off: ' + [string]$a.CheckId); Label = ('Off ' + [string]$a.CheckId); Quick = [string]$a.CheckId } -Status 'Building plan...'
    }
    elseif ($id -eq 'Recheck') { Start-PlJob -Job 'Recheck' -JobArgs @{ CheckIds = @([string]$a.CheckId) } -Status 'Re-checking...' }
    elseif ($id -eq 'Action') {
        $act = $a.Action
        Start-PlJob -Job 'PlanActions' -JobArgs @{ Actions = @($act); Source = ('Inventory: ' + [string]$act.Label); Title = ('Review: ' + [string]$act.Label); Label = [string]$act.Label; Quick = [string]$act.Label } -Status 'Building plan...'
    }
    elseif ($id -eq 'Restore') {
        Start-PlJob -Job 'PlanJournal' -JobArgs @{ Records = @($a.Records); Mode = 'Restore'; AllowUntrusted = [bool]$script:Ui.C.ChkAllowUntrusted.IsChecked; SourceFile = $script:Ui.JournalSource; Title = 'Restore previous values'; Label = 'Restore'; Quick = 'Restore' } -Status 'Building plan...'
    }
    elseif ($id -eq 'Replay') {
        Start-PlJob -Job 'PlanJournal' -JobArgs @{ Records = @($a.Records); Mode = 'Replay'; AllowUntrusted = [bool]$script:Ui.C.ChkAllowUntrusted.IsChecked; SourceFile = $script:Ui.JournalSource; Title = 'Replay recorded changes'; Label = 'Replay'; Quick = 'Replay' } -Status 'Building plan...'
    }
    elseif ($id -eq 'Route') { Start-PlRoute -Target ([string]$a.Target) }
    elseif ($id -eq 'ShowItems') { Show-PlFindingItems -CheckId ([string]$a.CheckId) }
    elseif ($id -eq 'ShowCheck') { Select-PlCheckRow -Id ([string]$a.CheckId) }
    elseif ($id -eq 'OpenLoc') { Open-PlItemLocation -Item $Row }
    elseif ($id -eq 'Report') { Open-PlBatchReport -Batch $Row }
    else { throw ("The command '{0}' has nothing behind it." -f $id) }
}

function Invoke-PlSwitchClick {
    <#
    .SYNOPSIS
        Handles a click on the Hardened tick box of a setting row: it ticks or unticks the change the box offers
        (Switch-PlTick). Nothing is written; the box shows the ticked position, framed, until Review and apply
        makes the change or the tick is taken away.
    .PARAMETER Grid
        The list the click came from.
    .PARAMETER EventArgs
        The WPF event arguments of the click.
    #>
    param($Grid, $EventArgs)
    $cb = $EventArgs.OriginalSource
    if ($cb -isnot [System.Windows.Controls.CheckBox]) { return }
    $row = $cb.DataContext
    # Bound again to the row: the click changed what the box shows, and whatever that left on the box (a current
    # value, or a local value in place of the binding) is replaced by the row's own state.
    $b = New-Object System.Windows.Data.Binding('SwitchShow')
    $b.Mode = [System.Windows.Data.BindingMode]::OneWay
    $b.FallbackValue = $false
    [void]$cb.SetBinding([System.Windows.Controls.Primitives.ToggleButton]::IsCheckedProperty, $b)
    if ($null -eq $row) { return }
    $EventArgs.Handled = $true
    if (-not $Grid.SelectedItems.Contains($row)) { $Grid.SelectedItem = $row }
    $ctx = Get-PlItemContext -GridName ([string]$Grid.Name) -Row $row
    if ($null -eq $ctx -or [string]$ctx.Kind -ne 'Check') {
        $script:Ui.C.TxtStatus.Text = 'Not ticked: the scan has not read this setting again yet. Tick it when the scan is done.'
        return
    }
    [void](Switch-PlTick -Row $ctx.Row)
    # The box that was clicked reads its row again, also when it is not found as a cell of its list.
    Update-PlCellView -Element $cb.Parent
}

function Open-PlRowItem {
    <#
    .SYNOPSIS
        Opens the details window for a row of a list (what a double-click or Enter on any row does), or says so
        when no row is selected.
    .PARAMETER GridName
        Name of the list.
    .PARAMETER Row
        The row; the list's focused row when omitted.
    #>
    param([string]$GridName, $Row)
    if ($null -eq $Row) { $Row = Get-PlFocusRow -Grid $script:Ui.C[$GridName] }
    if ($null -eq $Row) { [void](Show-PlMessage 'Select a row first.'); return }
    $ctx = Get-PlItemContext -GridName $GridName -Row $Row
    if ($null -eq $ctx) { [void](Show-PlMessage 'This row has no details yet. Scan first.'); return }
    Show-PlItemWindow -Kind ([string]$ctx.Kind) -Row $ctx.Row -From ([string]$ctx.From)
}

function Show-PlRowMenu {
    <#
    .SYNOPSIS
        Fills the context menu of a list for the row it was opened on, and returns $false when there is no row.
    .DESCRIPTION
        One row: first and in bold what a double-click or Enter does, "Details and actions". Then the commands
        that can run now, with what each does as its tooltip. Commands that cannot run are left out; the details
        window lists them with the reason. Several selected rows: what the toolbar does for a selection.
    .PARAMETER Grid
        The list.
    .PARAMETER Row
        The row the menu was opened on.
    #>
    param($Grid, $Row)
    $menu = $Grid.ContextMenu
    $menu.Items.Clear()
    if ($null -eq $Row) { return $false }
    $name = [string]$Grid.Name
    # Restore and Replay take selected changes before the batches: a change still selected below would be restored in
    # the place of the batch this menu is about (1.34.0).
    if ($name -eq 'GridBatches' -and $null -ne $script:Ui.C['GridEntries']) { $script:Ui.C['GridEntries'].UnselectAll() }
    $bulk = $script:PlBulkMenus[$name]
    if ($null -ne $bulk -and @($Grid.SelectedItems).Count -gt 1 -and $Grid.SelectedItems.Contains($Row)) {
        foreach ($b in @($bulk)) {
            $mi = New-Object System.Windows.Controls.MenuItem
            $mi.Header = ([string]$b.L).Replace('_', '__')
            $bn = [string]$b.B
            $mi.ToolTip = [string]$script:Ui.C[$bn].ToolTip
            $mi.IsEnabled = [bool]$script:Ui.C[$bn].IsEnabled
            $mi.Tag = @{ Button = $bn }
            [void]$menu.Items.Add($mi)
        }
        if ($name -eq 'GridInv') {
            foreach ($label in @(@($Grid.SelectedItems) | ForEach-Object { @($_.Actions) | ForEach-Object { [string]$_.Label } } | Sort-Object -Unique)) {
                $mi = New-Object System.Windows.Controls.MenuItem
                $mi.Header = ($label + ' (every selected item that has it)...').Replace('_', '__')
                $mi.ToolTip = (Get-PlActionEffects -Label $label)
                $mi.IsEnabled = (-not $script:Ui.Busy)
                $mi.Tag = @{ InvLabel = $label }
                [void]$menu.Items.Add($mi)
            }
        }
        return $true
    }
    $ctx = Get-PlItemContext -GridName $name -Row $Row
    if ($null -eq $ctx) { return $false }
    $cmds = @(Get-PlRowCommands -Kind ([string]$ctx.Kind) -Row $ctx.Row -IsAdmin ([bool]$script:Pl.IsAdmin) -Busy ([bool]$script:Ui.Busy) -From ([string]$ctx.From) | Where-Object { $_.Enabled })
    # First and in bold what a double-click or Enter does: the details window.
    $open = New-Object System.Windows.Controls.MenuItem
    $open.Header = 'Details and actions'
    $open.ToolTip = 'Opens this row: what it is and every way to change it, with the reason for anything that is not available now. The same as a double-click or Enter.'
    $open.Tag = @{ Open = $ctx }
    $open.FontWeight = [System.Windows.FontWeights]::Bold
    [void]$menu.Items.Add($open)
    if ($cmds.Count -gt 0) { [void]$menu.Items.Add((New-Object System.Windows.Controls.Separator)) }
    foreach ($cmd in $cmds) {
        $mi = New-Object System.Windows.Controls.MenuItem
        $mi.Header = ([string]$cmd.Label).Replace('_', '__')
        $mi.ToolTip = [string]$cmd.Explain
        $mi.Tag = @{ Command = $cmd; Ctx = $ctx }
        [void]$menu.Items.Add($mi)
    }
    return $true
}

function Invoke-PlMenuClick {
    <#
    .SYNOPSIS
        Runs the context menu item that was clicked: the details window, one command of the row, or a toolbar
        action for several selected rows.
    .PARAMETER Item
        The menu item; its Tag says what to run.
    #>
    param($Item)
    $t = $Item.Tag
    if ($null -eq $t) { return }
    if ($null -ne $t['Open']) { Show-PlItemWindow -Kind ([string]$t.Open.Kind) -Row $t.Open.Row -From ([string]$t.Open.From); return }
    if ($null -ne $t['Command']) { Invoke-PlItemCommand -Command $t.Command -Row $t.Ctx.Row; return }
    if ($null -ne $t['Button']) { Invoke-PlUiAction -Name ([string]$t.Button); return }
    if ($null -ne $t['InvLabel']) { Start-PlInvActionPlan -Label ([string]$t.InvLabel) -Items @($script:Ui.C.GridInv.SelectedItems) }
}
#endregion

function Register-PlUiActions {
    <#
    .SYNOPSIS
        Builds the table of button actions keyed by control name.
    #>
    $A = (New-PlMap)
    $A['BtnScan'] = {
        if ($script:Ui.Busy) { $script:Ui.C.TxtStatus.Text = $script:PlBusyWhy; return }
        $script:Ui.InvKept = $script:Ui.Inventory
        $script:Ui.InvShown = $false
        $script:Ui.ScanOpen = $true
        $script:Ui.Results.Clear()
        Start-PlJob -Job 'Scan' -JobArgs @{ SkipInventory = [bool]$script:Ui.C.ChkSkipInv.IsChecked } -Status 'Scanning...'
    }
    $A['BtnStop'] = {
        $j = $script:Ui.Job
        if ($null -eq $j -or $script:PlStoppableJobs -notcontains [string]$j.Name) {
            $script:Ui.C.TxtStatus.Text = 'Nothing to stop: a scan or a re-check can be stopped part-way, and none is running.'
            return
        }
        $script:Ui.Sync['Cancel'] = $true
        $script:Ui.C.BtnStop.IsEnabled = $false
        $script:Ui.C.TxtStatus.Text = 'Stopping after the check being read now...'
    }
    $A['BtnExport'] = {
        if ($null -eq $script:Ui.LastScan) { [void](Show-PlMessage 'Run a scan first.'); return }
        Show-PlReportWindow
    }
    $A['BtnDataDir'] = { Open-PlOwnFolder -Path $script:Pl.DataDir -Title 'The data folder of Palisade: choose a file to open' }
    $A['BtnAbout'] = { Show-PlAboutWindow }
    $A['BtnElevate'] = {
        if (Start-PlElevated -Arguments @(Get-PlThemeArguments -Requested $script:PlThemeRequested)) { $script:Ui.Window.Close() }
        else { $script:Ui.C.TxtStatus.Text = 'Palisade was not restarted: Windows did not start the elevated copy (the prompt may have been declined). The Log tab has the reason.' }
    }
    $A['BtnProfilePreview'] = {
        $row = $script:Ui.C.GridProfiles.SelectedItem
        if ($null -eq $row) { [void](Show-PlMessage 'Select a profile first.'); return }
        Start-PlProfilePreview -Record $row.Record
    }
    $A['BtnProfileOpen'] = {
        $dlg = New-Object Microsoft.Win32.OpenFileDialog
        $dlg.Filter = 'Palisade profile (*.json)|*.json|All files (*.*)|*.*'
        $dlg.InitialDirectory = (Get-PlUserProfileDir)
        if (-not $dlg.ShowDialog()) { return }
        $rec = Read-PlProfileFile -Path $dlg.FileName
        Update-PlProfileList -Extra $rec
        if (-not $rec.Valid) { [void](Show-PlMessage -Text ("This profile cannot be used:`r`n`r`n" + ($rec.Errors -join "`r`n")) -Icon 'Warning'); return }
        Start-PlProfilePreview -Record $rec
    }
    $A['BtnProfileFolder'] = {
        $dir = Get-PlUserProfileDir
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Open-PlOwnFolder -Path $dir -Title 'Your profiles: choose one to read or edit'
    }
    $A['BtnProfileReload'] = {
        Update-PlProfileList
        $script:Ui.C.TxtStatus.Text = ('Profile list read again: {0} profile(s).' -f @($script:Ui.C.GridProfiles.ItemsSource).Count)
    }
    $A['BtnSaveProfile'] = {
        $picked = @($script:Ui.C.GridChecks.SelectedItems | ForEach-Object { [string]$_.Id })
        if ($picked.Count -eq 0) { [void](Show-PlMessage 'Select one or more checks first.'); return }
        # Read-only checks report but change nothing; a profile cannot list them, so leave them out (Ctrl+A picks them too).
        $ids = @($picked | Where-Object { Test-PlCheckChangeable -Check (Get-PlCheckById $_) })
        if ($ids.Count -eq 0) { [void](Show-PlMessage 'The selected checks are read-only: Palisade reports them but cannot change them, so there is nothing to save in a profile.'); return }
        $readOnly = $picked.Count - $ids.Count
        $dir = Get-PlUserProfileDir
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'Palisade profile (*.json)|*.json'
        $dlg.InitialDirectory = $dir
        $dlg.FileName = 'My profile.json'
        if (-not $dlg.ShowDialog()) { return }
        $name = [System.IO.Path]::GetFileNameWithoutExtension($dlg.FileName)
        if ($name.Length -gt 60) { $name = $name.Substring(0, 60) }
        $desc = ('{0} checks saved from {1} on {2}. Edit this text to say what the profile is for.' -f $ids.Count, $env:COMPUTERNAME, (Get-Date -Format 'yyyy-MM-dd'))
        $rec = Save-PlProfile -Data (New-PlProfileData -Name $name -Description $desc -CheckIds $ids) -Path $dlg.FileName
        Write-PlLog ('Profile saved: {0} ({1} checks)' -f $dlg.FileName, $rec.CheckCount)
        Update-PlProfileList -Extra $rec
        $more = ''
        if ($readOnly -gt 0) { $more = (' {0} read-only check(s) were left out.' -f $readOnly) }
        [void](Show-PlMessage ('Saved {0} with {1} checks.{2} It is listed on the Overview tab, and the command line can use it with -Profile.' -f $dlg.FileName, $rec.CheckCount, $more))
    }
    $A['BtnSnapSave'] = {
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'Palisade reference snapshot (*.json)|*.json'
        $os = Get-PlOsInfo
        $dlg.FileName = ('Palisade-reference-{0}-{1}-{2}.json' -f $env:COMPUTERNAME, $os.Build, (Get-Date -Format 'yyyyMMdd'))
        if (-not $dlg.ShowDialog()) { return }
        Start-PlJob -Job 'Snapshot' -JobArgs @{ Path = $dlg.FileName } -Status 'Saving reference snapshot...'
    }
    $A['BtnSnapCompare'] = {
        $dlg = New-Object Microsoft.Win32.OpenFileDialog
        $dlg.Filter = 'Palisade reference snapshot (*.json)|*.json'
        if (-not $dlg.ShowDialog()) { return }
        Start-PlJob -Job 'CompareSnapshot' -JobArgs @{ Path = $dlg.FileName } -Status 'Comparing with the reference...'
    }
    $A['BtnSnapExport'] = {
        $rows = @($script:Ui.Drift)
        if ($rows.Count -eq 0) { [void](Show-PlMessage 'Compare with a reference first.'); return }
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'HTML report (*.html)|*.html'
        $dlg.FileName = ('Palisade-drift-{0}-{1}.html' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmm'))
        $dlg.InitialDirectory = $script:Pl.ReportDir
        if (-not $dlg.ShowDialog()) { return }
        $base = [System.IO.Path]::ChangeExtension($dlg.FileName, $null).TrimEnd('.')
        if (-not (Confirm-PlOverwrite -Paths @(($base + '.html'), ($base + '.csv')) -Chosen $dlg.FileName)) { return }
        Export-PlDriftReport -Rows $rows -Summary $script:Ui.DriftSummary -BasePath $base
        Write-PlLog ('Differences exported: ' + $base + '.html/.csv')
        Open-PlDocument -Path ($base + '.html')
    }
    $A['BtnHarden'] = {
        $ids = @($script:Ui.C.GridChecks.SelectedItems | ForEach-Object { $_.Id })
        if ($ids.Count -eq 0) { [void](Show-PlMessage 'Select one or more checks first.'); return }
        Start-PlJob -Job 'PlanChecks' -JobArgs @{ CheckIds = $ids; Mode = 'Recommended'; Source = 'Harden selected'; Title = 'Harden selected settings'; Label = 'Harden selected' } -Status 'Building plan...'
    }
    $A['BtnDefault'] = {
        $ids = @($script:Ui.C.GridChecks.SelectedItems | ForEach-Object { $_.Id })
        if ($ids.Count -eq 0) { [void](Show-PlMessage 'Select one or more checks first.'); return }
        Start-PlJob -Job 'PlanChecks' -JobArgs @{ CheckIds = $ids; Mode = 'Default'; Source = 'Revert to Windows default'; Title = 'Revert to Windows defaults'; Label = 'Revert to defaults' } -Status 'Building plan...'
    }
    $A['BtnRecheck'] = {
        $ids = @($script:Ui.C.GridChecks.SelectedItems | ForEach-Object { $_.Id })
        if ($ids.Count -eq 0) { [void](Show-PlMessage 'Select one or more checks first.'); return }
        Start-PlJob -Job 'Recheck' -JobArgs @{ CheckIds = $ids } -Status 'Re-checking...'
    }
    $A['BtnTickReview'] = { Start-PlTickReview }
    $A['BtnTickClear'] = {
        $n = Clear-PlTicks -All
        $script:Ui.C.TxtStatus.Text = ('Took away {0} tick(s). Nothing was changed.' -f $n)
    }
    $A['BtnCheckItem'] = { Open-PlRowItem -GridName 'GridChecks' }
    $A['BtnInvItem'] = { Open-PlRowItem -GridName 'GridInv' }
    $A['BtnEntryItem'] = {
        # A selected change wins over the batch it belongs to, as it does for Restore and Replay.
        if (@($script:Ui.C.GridEntries.SelectedItems).Count -gt 0) { Open-PlRowItem -GridName 'GridEntries' } else { Open-PlRowItem -GridName 'GridBatches' }
    }
    $A['BtnInvAction'] = {
        $label = [string]$script:Ui.C.CmbInvAction.SelectedItem
        $sel = @($script:Ui.C.GridInv.SelectedItems)
        if (-not $label -or $sel.Count -eq 0) { [void](Show-PlMessage 'Select an item and an action first.'); return }
        Start-PlInvActionPlan -Label $label -Items $sel
    }
    $A['BtnOpenLoc'] = { Open-PlItemLocation -Item $script:Ui.C.GridInv.SelectedItem }
    $A['BtnCopyInv'] = {
        $sel = @($script:Ui.C.GridInv.SelectedItems)
        if ($sel.Count -eq 0) { [void](Show-PlMessage 'Select one or more items first.'); return }
        $t = ($sel | ForEach-Object { Get-PlInvDetailText -I $_ }) -join "`r`n`r`n"
        # Tabs would split a value over spreadsheet cells when pasted, and a cell that starts with "=" runs.
        Set-PlClipboard -Text ($t.Replace("`t", '    '))
        $script:Ui.C.TxtStatus.Text = ('Copied the details of {0} item(s) to the clipboard.' -f $sel.Count)
    }
    $A['BtnJrnReload'] = {
        Update-PlJournalView -Path $script:Pl.JournalPath
        $script:Ui.C.TxtStatus.Text = ('Change journal read again: {0} batch(es).' -f @($script:Ui.C.GridBatches.ItemsSource).Count)
    }
    $A['BtnJrnOpen'] = {
        $dlg = New-Object Microsoft.Win32.OpenFileDialog
        $dlg.Filter = 'Palisade change file (*.jsonl)|*.jsonl|All files (*.*)|*.*'
        $dlg.InitialDirectory = $script:Pl.ReportDir
        if (-not $dlg.ShowDialog()) { return }
        Update-PlJournalView -Path $dlg.FileName
        $script:Ui.C.TxtStatus.Text = ('Showing the change file {0}: {1} batch(es). Reload goes back to this computer''s journal.' -f $dlg.FileName, @($script:Ui.C.GridBatches.ItemsSource).Count)
    }
    $A['BtnRestore'] = {
        $recs = @(Get-PlSelectedJournalRecords)
        if ($recs.Count -eq 0) { [void](Show-PlMessage 'Select a batch or individual entries first.'); return }
        Start-PlJob -Job 'PlanJournal' -JobArgs @{ Records = $recs; Mode = 'Restore'; AllowUntrusted = [bool]$script:Ui.C.ChkAllowUntrusted.IsChecked; SourceFile = $script:Ui.JournalSource; Title = 'Restore previous values'; Label = 'Restore' } -Status 'Building restore plan...'
    }
    $A['BtnReplay'] = {
        $recs = @(Get-PlSelectedJournalRecords)
        if ($recs.Count -eq 0) { [void](Show-PlMessage 'Select a batch or individual entries first.'); return }
        Start-PlJob -Job 'PlanJournal' -JobArgs @{ Records = $recs; Mode = 'Replay'; AllowUntrusted = [bool]$script:Ui.C.ChkAllowUntrusted.IsChecked; SourceFile = $script:Ui.JournalSource; Title = 'Replay recorded changes'; Label = 'Replay' } -Status 'Building replay plan...'
    }
    $A['BtnJrnExport'] = {
        $recs = @(Get-PlSelectedJournalRecords)
        if ($recs.Count -eq 0) { [void](Show-PlMessage 'Select a batch or entries first.'); return }
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'Palisade change file (*.jsonl)|*.jsonl'
        $dlg.FileName = ('Palisade-changes-{0}-{1}.jsonl' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmm'))
        if (-not $dlg.ShowDialog()) { return }
        $base = [System.IO.Path]::ChangeExtension($dlg.FileName, $null).TrimEnd('.')
        if (-not (Confirm-PlOverwrite -Paths @(($base + '.html'), ($base + '.csv')) -Chosen $dlg.FileName)) { return }
        Export-PlJournalSlice -Records $recs -Path $dlg.FileName
        New-PlChangeReport -Records $recs -Path ($base + '.html') -Title 'Palisade change report (export)'
        Export-PlChangeCsv -Records $recs -Path ($base + '.csv')
        Write-PlLog ('Exported {0} journal entries to {1}' -f $recs.Count, $dlg.FileName)
        $script:Ui.C.TxtStatus.Text = ('Exported {0} change(s) to {1}, with an HTML report and a CSV next to it.' -f $recs.Count, $dlg.FileName)
    }
    $A['BtnJrnReport'] = {
        $b = $script:Ui.C.GridBatches.SelectedItem
        if ($null -eq $b) { [void](Show-PlMessage 'Select a batch first.'); return }
        Open-PlBatchReport -Batch $b
    }
    $A['BtnOpenLog'] = {
        if ($script:Pl.LogPath -and (Test-Path -LiteralPath $script:Pl.LogPath)) { Open-PlDocument -Path $script:Pl.LogPath }
        else { [void](Show-PlMessage ('There is no log file to open yet. It is written to: ' + [string]$script:Pl.LogPath)) }
    }
    $script:Ui.Actions = $A
}

function Confirm-PlWindowClose {
    <#
    .SYNOPSIS
        Says whether the window may close now; asks first when a task is running (1.33.0).
    .DESCRIPTION
        A task that applies changes is never cut off. A change is written, read back and then journaled, and a task
        stopped in between left a change that the journal, and so Restore, knew nothing of. It gets a sign instead
        (StopApply, see Invoke-PlPlan): it ends after the change it is working on, writes the journal and the report,
        and the window closes then (Invoke-PlUiTick).
    #>
    if (-not $script:Ui.Busy) { return $true }
    $name = ''
    if ($null -ne $script:Ui.Job) { $name = [string]$script:Ui.Job.Name }
    if ($name -ne 'Apply') {
        $ans = Show-PlMessage -Text 'A task is still running. It changes no setting. Close Palisade anyway?' -Title 'Palisade' -Buttons 'YesNo' -Icon 'Warning' -Default 'No'
        if ([string]$ans -ne 'Yes') { return $false }
        # The answer was about the task of that moment. When changes are being applied by now, the question is theirs.
        $name = ''
        if ($null -ne $script:Ui.Job) { $name = [string]$script:Ui.Job.Name }
        if ($name -ne 'Apply') {
            $script:Ui.Sync['Cancel'] = $true
            return $true
        }
    }
    $wait = 'Palisade closes when the change it is working on is finished and in the journal...'
    if ($script:Ui.CloseWhenDone) { $script:Ui.C.TxtStatus.Text = $wait; return $false }
    $ans = Show-PlMessage -Text "Changes are being applied.`r`n`r`nPalisade can finish the change it is working on, write it to the journal, leave out the rest, and close. Do that?" -Title 'Palisade' -Buttons 'YesNo' -Icon 'Warning' -Default 'No'
    if ([string]$ans -ne 'Yes') { return $false }
    # The batch can have ended while the question was open.
    if ($null -eq $script:Ui.Job) { return $true }
    $script:Ui.Sync['StopApply'] = $true
    $script:Ui.CloseWhenDone = $true
    $script:Ui.PendingJobs.Clear()
    $script:Ui.C.TxtStatus.Text = $wait
    return $false
}

function Connect-PlUiEvents {
    <#
    .SYNOPSIS
        Wires the GUI's buttons, grids and filters to their handlers.
    #>
    $c = $script:Ui.C
    foreach ($n in @('BtnScan', 'BtnStop', 'BtnExport', 'BtnDataDir', 'BtnElevate', 'BtnAbout', 'BtnProfilePreview', 'BtnProfileOpen', 'BtnProfileFolder', 'BtnProfileReload', 'BtnSaveProfile', 'BtnSnapSave', 'BtnSnapCompare', 'BtnSnapExport', 'BtnCheckItem', 'BtnHarden', 'BtnDefault', 'BtnRecheck', 'BtnInvItem', 'BtnInvAction', 'BtnOpenLoc', 'BtnCopyInv', 'BtnJrnReload', 'BtnJrnOpen', 'BtnEntryItem', 'BtnRestore', 'BtnReplay', 'BtnJrnExport', 'BtnJrnReport', 'BtnOpenLog', 'BtnTickReview', 'BtnTickClear')) {
        $c[$n].Add_Click({ Invoke-PlUiAction -Name $this.Name -EventArgs $_ })
    }
    # The Hardened tick box of a setting row, in every list that shows settings. A click on a column header is a
    # button click too and arrives here; Invoke-PlSwitchClick takes tick boxes only.
    foreach ($n in @('GridChecks', 'GridTop', 'GridToggles')) {
        $c[$n].AddHandler([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent, [System.Windows.RoutedEventHandler]{
                param($sender, $e)
                try { Invoke-PlSwitchClick -Grid $sender -EventArgs $e } catch { Show-PlError $_ }
            })
    }
    # Ctrl+C in a list: the cells get the rule of the CSV files, so that a value that starts with "=" is no formula
    # in the spreadsheet it is pasted into (1.34.0).
    foreach ($n in @('GridChecks', 'GridTop', 'GridTargets', 'GridToggles', 'GridInv', 'GridEntries', 'GridBatches', 'GridDrift', 'GridProfiles', 'GridCats')) {
        $c[$n].Add_CopyingRowClipboardContent({ param($sender, $e) try { Protect-PlCopiedRow -EventArgs $e } catch { Show-PlError $_ } })
    }
    $c.GridChecks.Add_SelectionChanged({
            try {
                $r = $script:Ui.C.GridChecks.SelectedItem
                $script:Ui.C.TxtCheckDetail.Text = Get-PlCheckDetailText -R $r
                if ($null -ne $r) { $script:Ui.C.GridTargets.ItemsSource = @($r.Targets) } else { $script:Ui.C.GridTargets.ItemsSource = $null }
            }
            catch { Show-PlError $_ }
        })
    # Every list whose rows can be opened. A double-click, Enter or Alt+Enter opens the details window of the row
    # (what it is and every command it has), in every list alike; a right-click, the Menu key or Shift+F10 opens
    # the same commands as a menu. A click on a Hardened box only ticks it (Invoke-PlSwitchClick).
    foreach ($n in @('GridChecks', 'GridTop', 'GridToggles', 'GridInv', 'GridEntries', 'GridBatches', 'GridDrift')) {
        $c[$n].ContextMenu = New-Object System.Windows.Controls.ContextMenu
        $c[$n].ContextMenu.AddHandler([System.Windows.Controls.MenuItem]::ClickEvent, [System.Windows.RoutedEventHandler]{
                param($sender, $e)
                try { Invoke-PlMenuClick -Item $e.OriginalSource } catch { Show-PlError $_ }
            })
        $c[$n].Add_MouseDoubleClick({
                param($sender, $e)
                try {
                    if ($e.ChangedButton -ne [System.Windows.Input.MouseButton]::Left) { return }
                    $r = Get-PlRowFromEvent -EventArgs $e
                    if ($null -ne $r) { Open-PlRowItem -GridName ([string]$sender.Name) -Row $r.Item }
                }
                catch { Show-PlError $_ }
            })
        $c[$n].Add_PreviewKeyDown({
                param($sender, $e)
                try {
                    # With Alt held, WPF reports the key as a system key.
                    $key = $e.Key
                    if ($key -eq [System.Windows.Input.Key]::System) { $key = $e.SystemKey }
                    if ($key -ne [System.Windows.Input.Key]::Return) { return }
                    $mods = [System.Windows.Input.Keyboard]::Modifiers
                    $alt = ($mods -eq [System.Windows.Input.ModifierKeys]::Alt)
                    if (-not $alt -and $mods -ne [System.Windows.Input.ModifierKeys]::None) { return }
                    if ($null -eq (Get-PlFocusRow -Grid $sender)) { return }
                    $e.Handled = $true
                    Open-PlRowItem -GridName ([string]$sender.Name)
                }
                catch { Show-PlError $_ }
            })
        # A right-click selects the row under the pointer unless that row is part of the selection already, so
        # the menu is about what was clicked. MenuRow: no row means no menu (a header, a scroll bar, empty space).
        $c[$n].Add_PreviewMouseRightButtonDown({
                param($sender, $e)
                try {
                    $r = Get-PlRowFromEvent -EventArgs $e -ThroughButtons
                    $script:Ui.MenuRow = $null
                    $script:Ui.MenuMouse = $true
                    if ($null -ne $r) {
                        $script:Ui.MenuRow = $r.Item
                        # A list without commands for several rows shows one row's menu, so only that row stays selected.
                        $gn = [string]$sender.Name
                        if (-not $r.IsSelected -or $null -eq $script:PlBulkMenus[$gn]) { $sender.SelectedItem = $r.Item }
                    }
                }
                catch { Show-PlError $_ }
            })
        $c[$n].Add_ContextMenuOpening({
                param($sender, $e)
                try {
                    # After a right-click the menu is for the row that was clicked. Opened from the keyboard (the Menu
                    # key, Shift+F10: no right-click came first, and WPF reports no pointer position) it is for the row
                    # the keyboard is on. Both signs are read, so neither has to be right on its own.
                    $mouse = [bool]$script:Ui.MenuMouse
                    $script:Ui.MenuMouse = $false
                    $row = $null
                    if ($mouse -and $e.CursorLeft -ge 0) { $row = $script:Ui.MenuRow } else { $row = Get-PlFocusRow -Grid $sender }
                    if (-not (Show-PlRowMenu -Grid $sender -Row $row)) { $e.Handled = $true }
                }
                catch { $e.Handled = $true; Show-PlError $_ }
            })
    }
    $c.GridProfiles.Add_MouseDoubleClick({
            param($sender, $e)
            try {
                $r = Get-PlRowFromEvent -EventArgs $e
                if ($null -ne $r) { Start-PlProfilePreview -Record $r.Item.Record }
            }
            catch { Show-PlError $_ }
        })
    $c.GridProfiles.Add_PreviewKeyDown({
            param($sender, $e)
            try {
                if ($e.Key -ne [System.Windows.Input.Key]::Return -or $null -eq $sender.SelectedItem) { return }
                $e.Handled = $true
                Start-PlProfilePreview -Record $sender.SelectedItem.Record
            }
            catch { Show-PlError $_ }
        })
    $c.GridCats.Add_MouseDoubleClick({
            param($sender, $e)
            try {
                $r = Get-PlRowFromEvent -EventArgs $e
                if ($null -ne $r) { Show-PlCategory -Name ([string]$r.Item.Category) }
            }
            catch { Show-PlError $_ }
        })
    $c.GridCats.Add_PreviewKeyDown({
            param($sender, $e)
            try {
                if ($e.Key -ne [System.Windows.Input.Key]::Return -or $null -eq $sender.SelectedItem) { return }
                $e.Handled = $true
                Show-PlCategory -Name ([string]$sender.SelectedItem.Category)
            }
            catch { Show-PlError $_ }
        })
    $c.GridInv.Add_SelectionChanged({
            try {
                $sel = @($script:Ui.C.GridInv.SelectedItems)
                $script:Ui.C.TxtInvDetail.Text = Get-PlInvDetailText -I $script:Ui.C.GridInv.SelectedItem
                $labels = @($sel | ForEach-Object { @($_.Actions) | ForEach-Object { $_.Label } } | Sort-Object -Unique)
                # The action chosen before stays chosen when the new selection has it too.
                $was = [string]$script:Ui.C.CmbInvAction.SelectedItem
                $script:Ui.C.CmbInvAction.ItemsSource = $labels
                if ($labels.Count -gt 0) { $script:Ui.C.CmbInvAction.SelectedIndex = [Math]::Max(0, [Array]::IndexOf([string[]]$labels, $was)) }
            }
            catch { Show-PlError $_ }
        })
    $c.GridBatches.Add_SelectionChanged({
            try { $script:Ui.C.GridEntries.ItemsSource = @(Get-PlEntryRows -Records @($script:Ui.C.GridBatches.SelectedItems | ForEach-Object { $_.Records })) }
            catch { Show-PlError $_ }
        })
    $c.TxtCheckSearch.Add_TextChanged({ if ($null -ne $script:Ui.CheckSearchTimer) { $script:Ui.CheckSearchTimer.Stop(); $script:Ui.CheckSearchTimer.Start() } })
    $c.CmbCat.Add_SelectionChanged({ if ($null -ne $script:Ui.CheckView) { $script:Ui.CheckView.Refresh() } })
    $c.CmbStatus.Add_SelectionChanged({ if ($null -ne $script:Ui.CheckView) { $script:Ui.CheckView.Refresh() } })
    $c.ChkChanged.Add_Click({ if ($null -ne $script:Ui.CheckView) { $script:Ui.CheckView.Refresh() } })
    # Checked and Unchecked, not Click: a screen reader turns the box without a click.
    $c.ChkOtherWin.Add_Checked({ if ($null -ne $script:Ui.CheckView) { $script:Ui.CheckView.Refresh() } })
    $c.ChkOtherWin.Add_Unchecked({ if ($null -ne $script:Ui.CheckView) { $script:Ui.CheckView.Refresh() } })
    $c.ChkToggleOther.Add_Checked({ if ($null -ne $script:Ui.ToggleView) { $script:Ui.ToggleView.Refresh() } })
    $c.ChkToggleOther.Add_Unchecked({ if ($null -ne $script:Ui.ToggleView) { $script:Ui.ToggleView.Refresh() } })
    # A few dozen switches: filtered at once, with no timer.
    $c.TxtToggleSearch.Add_TextChanged({
            try {
                if ($null -ne $script:Ui.ToggleView) { $script:Ui.ToggleView.Refresh() }
                Update-PlSearchStatus -Grid 'GridToggles'
            }
            catch { Show-PlError $_ }
        })
    $c.TxtInvSearch.Add_TextChanged({ if ($null -ne $script:Ui.InvSearchTimer) { $script:Ui.InvSearchTimer.Stop(); $script:Ui.InvSearchTimer.Start() } })
    $c.CmbKind.Add_SelectionChanged({ if ($null -ne $script:Ui.InvView) { $script:Ui.InvView.Refresh() } })
    $c.ChkNonDefault.Add_Click({ if ($null -ne $script:Ui.InvView) { $script:Ui.InvView.Refresh() } })
    $c.ChkFlagged.Add_Click({ if ($null -ne $script:Ui.InvView) { $script:Ui.InvView.Refresh() } })
    $c.CmbSnapArea.Add_SelectionChanged({ if ($null -ne $script:Ui.DriftView) { $script:Ui.DriftView.Refresh() } })
    $c.TxtSnapSearch.Add_TextChanged({ if ($null -ne $script:Ui.DriftSearchTimer) { $script:Ui.DriftSearchTimer.Stop(); $script:Ui.DriftSearchTimer.Start() } })
    $c.CmbTheme.Add_SelectionChanged({ Set-PlThemeChoice -Index ([int]$this.SelectedIndex) })
    # A tab that comes to the front fades in. The lists inside a tab raise the same event when a row is selected; those are not for this.
    $c.Tabs.Add_SelectionChanged({
            if (-not [object]::ReferenceEquals($_.OriginalSource, $this)) { return }
            $tab = $null
            if ($_.AddedItems.Count -gt 0) { $tab = $_.AddedItems[0] }
            if ($tab -is [System.Windows.Controls.TabItem]) { Start-PlEntrance -Element $tab.Content -Ms 140 -Rise 6 }
        })
    $script:Ui.Window.Add_Closing({
            if (-not (Confirm-PlWindowClose)) { $_.Cancel = $true; return }
            try { $script:Ui.Timer.Stop() } catch { }
            Stop-PlWorkerForClose
        })
    $script:Ui.Window.Add_ContentRendered({
            if (-not $script:Ui.Started) {
                $script:Ui.Started = $true
                Invoke-PlUiAction -Name 'BtnScan'
            }
        })
}
#endregion

function New-PlMainWindow {
    <#
    .SYNOPSIS
        Builds the main window with its state, actions and event wiring. Nothing is shown and no timer runs.
    .DESCRIPTION
        Separate from Start-PlGui so a test can build and wire the window without showing it: a control the
        wiring names but the window lacks, or an event a control does not have, fails here.
    #>
    Initialize-PlWpf
    $sync = [hashtable]::Synchronized(@{ Cancel = $false; Queue = (New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'); SigCache = [hashtable]::Synchronized((New-PlMap)) })
    $script:Pl.Sync = $sync
    $script:Pl.SigCache = $sync['SigCache']
    $w = New-PlWindow -Xaml $script:PlMainXaml
    $script:Ui = @{
        Window = $w.Window; C = $w.C; Sync = $sync; Job = $null; Busy = $false; PendingPlan = $null
        PendingJobs = (New-Object System.Collections.ArrayList); Results = (New-Object 'System.Collections.ObjectModel.ObservableCollection[object]')
        Inventory = @(); InvKept = @(); InvShown = $false; ScanOpen = $false; InvView = $null; CheckView = $null; ToggleRows = @(); ToggleView = $null; LastScan = $null; JournalSource = ''; Actions = (New-PlMap); Started = $false; Timer = $null; InTick = $false
        WorkerRs = $null; CheckSearchTimer = $null; InvSearchTimer = $null; LogBuffer = (New-Object System.Text.StringBuilder); LogLines = 0
        Drift = @(); DriftView = $null; DriftSummary = ''; DriftSearchTimer = $null; ExtraProfiles = $null
        ItemOpen = $false; ItemChoice = $null; ItemText = ''; MenuRow = $null; MenuMouse = $false; AboutOpen = $false; AboutText = ''; QuickNote = ''; SearchNote = ''; SearchBefore = ''; CloseWhenDone = $false; BoxOpen = 0; FocusBack = ''
        Ticks = (New-PlOrderedMap); OtherIds = (New-PlMap)
        ReportOpen = $false; ReportLast = $null; ReportC = $null; ReportBase = ''
    }
    $c = $script:Ui.C
    try { Set-PlOtherWindowsView } catch { Write-PlLog ('Could not tell which checks are for another version of Windows: ' + $_.Exception.Message) 'Warn' }
    try { $script:PlAbsentRoutes = Get-PlAbsentRoutes } catch { Write-PlLog ('Could not tell which consoles this edition has: ' + $_.Exception.Message) 'Warn' }
    Set-PlResultsView -Items @()
    $c.CmbCat.ItemsSource = @('All categories') + @(@((Get-PlCatalog).categories) | ForEach-Object { [string]$_.name })
    $c.CmbCat.SelectedIndex = 0
    $c.CmbStatus.ItemsSource = @('All', 'Fail + Warn', 'Fail', 'Warn', 'Pass', 'Info', 'N/A', 'NeedsAdmin', 'Error')
    $c.CmbStatus.SelectedIndex = 0
    # The theme can be changed in the window only between the themes drawn with Palisade's own controls.
    # The list is Follow Windows and then the themes the window can switch to while it is open (Set-PlThemeChoice).
    $picks = @(Get-PlThemeChoices -Picked)
    $c.CmbTheme.ItemsSource = @('Follow Windows') + $picks
    $c.CmbTheme.SelectedIndex = [Math]::Max(0, [Array]::IndexOf([string[]](@('Auto') + $picks), [string]$script:PlThemeRequested))
    if ((Get-PlThemeVariant -Theme $script:PlTheme) -ne 'Own') {
        $c.CmbTheme.Visibility = [System.Windows.Visibility]::Collapsed
        $c.TxtTheme.Visibility = [System.Windows.Visibility]::Collapsed
    }
    Register-PlUiActions
    Connect-PlUiEvents
    Update-PlHostText
    try { Update-PlProfileList } catch { Write-PlLog ('Profile list failed: ' + $_.Exception.Message) 'Warn' }
    try { Update-PlJournalView -Path $script:Pl.JournalPath } catch { Write-PlLog ('Journal load failed: ' + $_.Exception.Message) 'Warn' }
}

function Start-PlGui {
    <#
    .SYNOPSIS
        Builds the main window, starts its timers and runs it until it closes.
    #>
    New-PlMainWindow
    # Filter boxes refresh 250 ms after the last keystroke instead of on every character.
    $script:Ui.CheckSearchTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:Ui.CheckSearchTimer.Interval = [TimeSpan]::FromMilliseconds(250)
    $script:Ui.CheckSearchTimer.Add_Tick({
            $script:Ui.CheckSearchTimer.Stop()
            try {
                if ($null -ne $script:Ui.CheckView) { $script:Ui.CheckView.Refresh() }
                Update-PlSearchStatus -Grid 'GridChecks'
            }
            catch { Show-PlError $_ }
        })
    $script:Ui.InvSearchTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:Ui.InvSearchTimer.Interval = [TimeSpan]::FromMilliseconds(250)
    $script:Ui.InvSearchTimer.Add_Tick({ $script:Ui.InvSearchTimer.Stop(); if ($null -ne $script:Ui.InvView) { $script:Ui.InvView.Refresh() } })
    $script:Ui.DriftSearchTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:Ui.DriftSearchTimer.Interval = [TimeSpan]::FromMilliseconds(250)
    $script:Ui.DriftSearchTimer.Add_Tick({ $script:Ui.DriftSearchTimer.Stop(); if ($null -ne $script:Ui.DriftView) { $script:Ui.DriftView.Refresh() } })
    $timer = New-Object System.Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds(120)
    $timer.Add_Tick({ Invoke-PlUiTick })
    $script:Ui.Timer = $timer
    $timer.Start()
    Write-PlLog ('Palisade {0} started. Data folder: {1}' -f $script:PlVersion, $script:Pl.DataDir)
    [void]$script:Ui.Window.ShowDialog()
    $timer.Stop()
}
#endregion
