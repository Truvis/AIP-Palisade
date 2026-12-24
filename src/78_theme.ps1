#region ---------------------------------------------------------------- Themes and motion (WPF)
# The look of the window. Colours have names ($script:PlThemeTable in 05_data.ps1) and the window definitions refer
# to them as {DynamicResource Pl.<name>}; this file turns a theme into brushes, picks the theme from the Windows app
# mode, and holds the control templates of the themes with Palisade's own controls (Light, Graphite, Sand, Ocean,
# Midnight, Forest, Cyberpunk, Starship, Phosphor: $script:PlThemeInfo in 05_data.ps1). Classic keeps the stock Windows controls
# with the colours of version 1.7, and a Windows contrast theme gets the stock controls with the system colours.
# Motion is three short entrances, switched off where Windows says not to animate.

$script:PlThemeRequested = 'Auto'
$script:PlTheme = ''

# The styles every window starts from, in two versions with the same keys. New-PlWindow puts one of them where a
# window definition says <!--PL-BASE-STYLES-->. Stock: the keys, and otherwise the Windows look.
#
# A yes/no column that only reports something (Needs restart, Can undo, Trusted) is a DataGridCheckBoxColumn with
# ElementStyle PlGridCheck and CellStyle PlMarkCell. PlGridCheck draws no box: a check mark when the value is true
# and nothing when it is false, so it does not look like something to click, and it takes no clicks or focus (a
# click on a box with a one-way binding would replace the binding with the clicked value). The text that explains
# a column is set on the column as ToolTipService.ToolTip; the header style and PlMarkCell show it when the pointer
# is on the header or on a cell of that column. A column without one shows no tooltip of its own.
$script:PlStylesStock = @'
    <Style x:Key="PlButton" TargetType="Button"/>
    <Style x:Key="PlDataGrid" TargetType="DataGrid">
      <Setter Property="MinRowHeight" Value="30"/>
    </Style>
    <Style x:Key="PlToolTip" TargetType="ToolTip"/>
    <Style x:Key="PlGridCheck" TargetType="CheckBox">
      <Setter Property="AutomationProperties.Name" Value="{Binding Column.Header, RelativeSource={RelativeSource AncestorType=DataGridCell}}"/>
      <Setter Property="IsHitTestVisible" Value="False"/>
      <Setter Property="Focusable" Value="False"/>
      <Setter Property="HorizontalAlignment" Value="Center"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="CheckBox">
            <TextBlock x:Name="Mark" Text="" FontFamily="Segoe Fluent Icons, Segoe MDL2 Assets" FontSize="12" Foreground="{Binding Foreground, RelativeSource={RelativeSource AncestorType=DataGridCell}}"/>
            <ControlTemplate.Triggers>
              <Trigger Property="IsChecked" Value="True"><Setter TargetName="Mark" Property="Text" Value="&#xE73E;"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="DataGridColumnHeader" BasedOn="{StaticResource {x:Type DataGridColumnHeader}}">
      <Setter Property="Padding" Value="8,6"/>
      <Setter Property="ToolTip" Value="{Binding Column.(ToolTipService.ToolTip), RelativeSource={RelativeSource Self}}"/>
      <Setter Property="ToolTipService.ShowDuration" Value="60000"/>
    </Style>
    <Style TargetType="DataGridCell" BasedOn="{StaticResource {x:Type DataGridCell}}">
      <Setter Property="Padding" Value="6,4"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="DataGridCell">
            <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" SnapsToDevicePixels="True">
              <ContentPresenter Margin="{TemplateBinding Padding}" VerticalAlignment="Center" SnapsToDevicePixels="{TemplateBinding SnapsToDevicePixels}"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="TabItem" BasedOn="{StaticResource {x:Type TabItem}}">
      <Setter Property="Padding" Value="12,6"/>
    </Style>
    <Style x:Key="PlMarkCell" TargetType="DataGridCell" BasedOn="{StaticResource {x:Type DataGridCell}}">
      <Setter Property="AutomationProperties.Name" Value="{Binding Column.Header, RelativeSource={RelativeSource Self}}"/>
      <Setter Property="ToolTip" Value="{Binding Column.(ToolTipService.ToolTip), RelativeSource={RelativeSource Self}}"/>
      <Setter Property="ToolTipService.ShowDuration" Value="60000"/>
    </Style>
'@

# Own: a template for every control the windows use, drawn with the named colours only. The part names (PART_...)
# and the bindings to the control are the ones WPF looks for; tools/xamlcheck.py checks them against the API.
$script:PlStylesOwn = @'
    <Style x:Key="PlFocus">
      <Setter Property="Control.Template">
        <Setter.Value>
          <ControlTemplate>
            <Grid>
              <Rectangle Margin="-3" StrokeThickness="1" Stroke="{DynamicResource Pl.FocusEdge}" RadiusX="5" RadiusY="5" SnapsToDevicePixels="True"/>
              <Rectangle Margin="-2" StrokeThickness="2" Stroke="{DynamicResource Pl.Focus}" RadiusX="4" RadiusY="4" SnapsToDevicePixels="True"/>
            </Grid>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="PlButton" TargetType="Button">
      <Setter Property="Foreground" Value="{DynamicResource Pl.BtnFg}"/>
      <Setter Property="Background" Value="{DynamicResource Pl.BtnBg}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.BtnBorder}"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="HorizontalContentAlignment" Value="Center"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="FocusVisualStyle" Value="{StaticResource PlFocus}"/>
      <Setter Property="SnapsToDevicePixels" Value="True"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Grid>
              <Border x:Name="Face" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="3"/>
              <Border x:Name="Tint" Background="{DynamicResource Pl.Hover}" CornerRadius="3" Opacity="0"/>
              <ContentPresenter Margin="{TemplateBinding Padding}" HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="{TemplateBinding VerticalContentAlignment}" RecognizesAccessKey="True"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Tint" Property="Opacity" Value="1"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="Tint" Property="Background" Value="{DynamicResource Pl.Pressed}"/><Setter TargetName="Tint" Property="Opacity" Value="1"/></Trigger>
              <Trigger Property="IsDefaulted" Value="True"><Setter TargetName="Face" Property="BorderBrush" Value="{DynamicResource Pl.Accent}"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.5"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="PlChromeButton" TargetType="Button">
      <Setter Property="Width" Value="46"/>
      <Setter Property="Foreground" Value="{DynamicResource Pl.HeaderFg}"/>
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="Focusable" Value="False"/>
      <Setter Property="IsTabStop" Value="False"/>
      <Setter Property="FontFamily" Value="Segoe Fluent Icons, Segoe MDL2 Assets"/>
      <Setter Property="FontSize" Value="10"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Grid Background="{TemplateBinding Background}">
              <Border x:Name="Tint" Background="{DynamicResource Pl.Hover}" Opacity="0"/>
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Tint" Property="Opacity" Value="1"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="Tint" Property="Background" Value="{DynamicResource Pl.Pressed}"/><Setter TargetName="Tint" Property="Opacity" Value="1"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="PlChromeClose" TargetType="Button" BasedOn="{StaticResource PlChromeButton}">
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True">
          <Setter Property="Background" Value="{DynamicResource Pl.CloseBg}"/>
          <Setter Property="Foreground" Value="{DynamicResource Pl.CloseFg}"/>
        </Trigger>
      </Style.Triggers>
    </Style>
    <Style TargetType="CheckBox">
      <Setter Property="Foreground" Value="{DynamicResource Pl.Text}"/>
      <Setter Property="Background" Value="{DynamicResource Pl.BtnBg}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.BtnBorder}"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="FocusVisualStyle" Value="{StaticResource PlFocus}"/>
      <Setter Property="SnapsToDevicePixels" Value="True"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="CheckBox">
            <Grid Background="Transparent">
              <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <Border x:Name="Box" Grid.Column="0" Width="14" Height="14" VerticalAlignment="Center" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="2">
                <Grid>
                  <Path x:Name="Mark" Data="M 2 6 L 5 9 L 10 3" Stroke="{DynamicResource Pl.BtnFg}" StrokeThickness="1.8" Visibility="Collapsed"/>
                  <Rectangle x:Name="Half" Width="6" Height="6" Fill="{DynamicResource Pl.BtnFg}" Visibility="Collapsed"/>
                </Grid>
              </Border>
              <ContentPresenter x:Name="Label" Grid.Column="1" HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="{TemplateBinding VerticalContentAlignment}" RecognizesAccessKey="True"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="HasContent" Value="True"><Setter TargetName="Label" Property="Margin" Value="6,0,0,0"/></Trigger>
              <Trigger Property="IsChecked" Value="True"><Setter TargetName="Mark" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsChecked" Value="{x:Null}"><Setter TargetName="Half" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Box" Property="BorderBrush" Value="{DynamicResource Pl.Accent}"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.5"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="PlGridCheck" TargetType="CheckBox">
      <Setter Property="AutomationProperties.Name" Value="{Binding Column.Header, RelativeSource={RelativeSource AncestorType=DataGridCell}}"/>
      <Setter Property="IsHitTestVisible" Value="False"/>
      <Setter Property="Focusable" Value="False"/>
      <Setter Property="HorizontalAlignment" Value="Center"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="CheckBox">
            <TextBlock x:Name="Mark" Text="" FontFamily="Segoe Fluent Icons, Segoe MDL2 Assets" FontSize="12" Foreground="{Binding Foreground, RelativeSource={RelativeSource AncestorType=DataGridCell}}"/>
            <ControlTemplate.Triggers>
              <Trigger Property="IsChecked" Value="True"><Setter TargetName="Mark" Property="Text" Value="&#xE73E;"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="ComboBoxItem">
      <Setter Property="Foreground" Value="{DynamicResource Pl.BtnFg}"/>
      <Setter Property="Padding" Value="8,5"/>
      <Setter Property="HorizontalContentAlignment" Value="Left"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ComboBoxItem">
            <Border x:Name="Bd" Background="Transparent" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
              <ContentPresenter HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsHighlighted" Value="True">
                <Setter TargetName="Bd" Property="Background" Value="{DynamicResource Pl.Sel}"/>
                <Setter Property="Foreground" Value="{DynamicResource Pl.SelFg}"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.5"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="ComboBox">
      <Setter Property="Foreground" Value="{DynamicResource Pl.BtnFg}"/>
      <Setter Property="Background" Value="{DynamicResource Pl.BtnBg}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.BtnBorder}"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="8,5,6,5"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="FocusVisualStyle" Value="{StaticResource PlFocus}"/>
      <Setter Property="ScrollViewer.CanContentScroll" Value="True"/>
      <Setter Property="ScrollViewer.HorizontalScrollBarVisibility" Value="Auto"/>
      <Setter Property="ScrollViewer.VerticalScrollBarVisibility" Value="Auto"/>
      <Setter Property="SnapsToDevicePixels" Value="True"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ComboBox">
            <Grid x:Name="Root">
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="22"/></Grid.ColumnDefinitions>
              <Popup x:Name="PART_Popup" Grid.ColumnSpan="2" AllowsTransparency="True" Placement="Bottom" Focusable="False" PopupAnimation="None" IsOpen="{Binding IsDropDownOpen, RelativeSource={RelativeSource TemplatedParent}}">
                <Border MinWidth="{Binding ActualWidth, ElementName=Root}" MaxHeight="{TemplateBinding MaxDropDownHeight}" Margin="0,1,0,0" Background="{DynamicResource Pl.BtnBg}" BorderBrush="{DynamicResource Pl.BtnBorder}" BorderThickness="1" CornerRadius="3">
                  <ScrollViewer>
                    <ItemsPresenter KeyboardNavigation.DirectionalNavigation="Contained" SnapsToDevicePixels="{TemplateBinding SnapsToDevicePixels}"/>
                  </ScrollViewer>
                </Border>
              </Popup>
              <ToggleButton x:Name="Drop" Grid.ColumnSpan="2" Focusable="False" IsTabStop="False" ClickMode="Press" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" IsChecked="{Binding IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}">
                <ToggleButton.Template>
                  <ControlTemplate TargetType="ToggleButton">
                    <Grid>
                      <Border x:Name="Face" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="3"/>
                      <Border x:Name="Tint" Background="{DynamicResource Pl.Hover}" CornerRadius="3" Opacity="0"/>
                      <Path Data="M 0 0 L 4 4 L 8 0" Stroke="{DynamicResource Pl.BtnFg}" StrokeThickness="1.5" HorizontalAlignment="Right" VerticalAlignment="Center" Margin="0,0,8,0"/>
                    </Grid>
                    <ControlTemplate.Triggers>
                      <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Tint" Property="Opacity" Value="1"/></Trigger>
                      <Trigger Property="IsChecked" Value="True"><Setter TargetName="Tint" Property="Background" Value="{DynamicResource Pl.Pressed}"/><Setter TargetName="Tint" Property="Opacity" Value="1"/></Trigger>
                    </ControlTemplate.Triggers>
                  </ControlTemplate>
                </ToggleButton.Template>
              </ToggleButton>
              <ContentPresenter Grid.Column="0" IsHitTestVisible="False" Margin="{TemplateBinding Padding}" HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="{TemplateBinding VerticalContentAlignment}" Content="{TemplateBinding SelectionBoxItem}" ContentTemplate="{TemplateBinding SelectionBoxItemTemplate}" ContentStringFormat="{TemplateBinding SelectionBoxItemStringFormat}"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.5"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="TabControl">
      <Setter Property="Foreground" Value="{DynamicResource Pl.Text}"/>
      <Setter Property="Background" Value="{DynamicResource Pl.Surface}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.Line}"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TabControl">
            <DockPanel KeyboardNavigation.TabNavigation="Local" SnapsToDevicePixels="True">
              <TabPanel DockPanel.Dock="Top" IsItemsHost="True" Panel.ZIndex="1" Margin="2,0,2,-1" KeyboardNavigation.TabIndex="1"/>
              <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" KeyboardNavigation.TabNavigation="Local" KeyboardNavigation.DirectionalNavigation="Contained" KeyboardNavigation.TabIndex="2">
                <ContentPresenter x:Name="PART_SelectedContentHost" ContentSource="SelectedContent" Margin="{TemplateBinding Padding}"/>
              </Border>
            </DockPanel>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="TabItem">
      <Setter Property="Foreground" Value="{DynamicResource Pl.Text}"/>
      <Setter Property="Padding" Value="14,8"/>
      <Setter Property="FocusVisualStyle" Value="{StaticResource PlFocus}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TabItem">
            <Grid SnapsToDevicePixels="True">
              <Border x:Name="Bd" Background="Transparent" BorderBrush="Transparent" BorderThickness="1,1,1,0" CornerRadius="3,3,0,0"/>
              <Border x:Name="Tint" Background="{DynamicResource Pl.Hover}" CornerRadius="3,3,0,0" Opacity="0"/>
              <Border x:Name="Top" Height="2" VerticalAlignment="Top" Background="{DynamicResource Pl.Accent}" CornerRadius="3,3,0,0" Visibility="Collapsed"/>
              <ContentPresenter ContentSource="Header" Margin="{TemplateBinding Padding}" HorizontalAlignment="Center" VerticalAlignment="Center" RecognizesAccessKey="True"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Tint" Property="Opacity" Value="1"/></Trigger>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="Bd" Property="Background" Value="{DynamicResource Pl.Surface}"/>
                <Setter TargetName="Bd" Property="BorderBrush" Value="{DynamicResource Pl.Line}"/>
                <Setter TargetName="Tint" Property="Opacity" Value="0"/>
                <Setter TargetName="Top" Property="Visibility" Value="Visible"/>
                <Setter Property="Panel.ZIndex" Value="1"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.5"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="PlDataGrid" TargetType="DataGrid">
      <Setter Property="Foreground" Value="{DynamicResource Pl.Text}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.Line}"/>
      <Setter Property="RowBackground" Value="{DynamicResource Pl.Surface}"/>
      <Setter Property="VerticalGridLinesBrush" Value="{DynamicResource Pl.Line}"/>
      <Setter Property="MinRowHeight" Value="30"/>
    </Style>
    <Style x:Key="PlGripper" TargetType="Thumb">
      <Setter Property="Width" Value="8"/>
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="Cursor" Value="SizeWE"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Thumb"><Border Background="{TemplateBinding Background}"/></ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="DataGridColumnHeader">
      <Setter Property="Foreground" Value="{DynamicResource Pl.Text}"/>
      <Setter Property="Background" Value="{DynamicResource Pl.Bar}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.Line}"/>
      <Setter Property="BorderThickness" Value="0,0,1,1"/>
      <Setter Property="Padding" Value="8,7"/>
      <Setter Property="HorizontalContentAlignment" Value="Left"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="ToolTip" Value="{Binding Column.(ToolTipService.ToolTip), RelativeSource={RelativeSource Self}}"/>
      <Setter Property="ToolTipService.ShowDuration" Value="60000"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="DataGridColumnHeader">
            <Grid>
              <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}"/>
              <Border x:Name="Tint" Background="{DynamicResource Pl.Hover}" Opacity="0"/>
              <DockPanel Margin="{TemplateBinding Padding}">
                <Path x:Name="Sort" DockPanel.Dock="Right" Data="M 0 4 L 4 0 L 8 4" Stroke="{DynamicResource Pl.Text}" StrokeThickness="1.5" VerticalAlignment="Center" Margin="6,0,0,0" Visibility="Collapsed"/>
                <ContentPresenter HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="{TemplateBinding VerticalContentAlignment}" RecognizesAccessKey="True"/>
              </DockPanel>
              <Thumb x:Name="PART_LeftHeaderGripper" HorizontalAlignment="Left" Style="{StaticResource PlGripper}"/>
              <Thumb x:Name="PART_RightHeaderGripper" HorizontalAlignment="Right" Style="{StaticResource PlGripper}"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Tint" Property="Opacity" Value="1"/></Trigger>
              <Trigger Property="SortDirection" Value="Ascending"><Setter TargetName="Sort" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="SortDirection" Value="Descending"><Setter TargetName="Sort" Property="Visibility" Value="Visible"/><Setter TargetName="Sort" Property="Data" Value="M 0 0 L 4 4 L 8 0"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="DataGridCell">
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="BorderBrush" Value="Transparent"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="6,4"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="DataGridCell">
            <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" SnapsToDevicePixels="True">
              <ContentPresenter Margin="{TemplateBinding Padding}" VerticalAlignment="Center" SnapsToDevicePixels="{TemplateBinding SnapsToDevicePixels}"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="IsSelected" Value="True">
          <Setter Property="Background" Value="{DynamicResource Pl.Sel}"/>
          <Setter Property="BorderBrush" Value="{DynamicResource Pl.Sel}"/>
          <Setter Property="Foreground" Value="{DynamicResource Pl.SelFg}"/>
        </Trigger>
        <Trigger Property="IsKeyboardFocusWithin" Value="True">
          <Setter Property="BorderBrush" Value="{DynamicResource Pl.Focus}"/>
        </Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="PlMarkCell" TargetType="DataGridCell" BasedOn="{StaticResource {x:Type DataGridCell}}">
      <Setter Property="AutomationProperties.Name" Value="{Binding Column.Header, RelativeSource={RelativeSource Self}}"/>
      <Setter Property="ToolTip" Value="{Binding Column.(ToolTipService.ToolTip), RelativeSource={RelativeSource Self}}"/>
      <Setter Property="ToolTipService.ShowDuration" Value="60000"/>
    </Style>
    <Style x:Key="PlScrollPage" TargetType="RepeatButton">
      <Setter Property="Focusable" Value="False"/>
      <Setter Property="IsTabStop" Value="False"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="RepeatButton"><Border Background="Transparent"/></ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="PlScrollThumb" TargetType="Thumb">
      <Setter Property="Focusable" Value="False"/>
      <Setter Property="IsTabStop" Value="False"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Thumb">
            <Grid Background="Transparent">
              <Border x:Name="Bar" Margin="3" CornerRadius="3" Background="{DynamicResource Pl.Thumb}"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bar" Property="Margin" Value="2"/></Trigger>
              <Trigger Property="IsDragging" Value="True"><Setter TargetName="Bar" Property="Margin" Value="2"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <ControlTemplate x:Key="PlScrollV" TargetType="ScrollBar">
      <Grid Background="{TemplateBinding Background}">
        <Track x:Name="PART_Track" IsDirectionReversed="True">
          <Track.DecreaseRepeatButton><RepeatButton Style="{StaticResource PlScrollPage}" Command="{x:Static ScrollBar.PageUpCommand}"/></Track.DecreaseRepeatButton>
          <Track.IncreaseRepeatButton><RepeatButton Style="{StaticResource PlScrollPage}" Command="{x:Static ScrollBar.PageDownCommand}"/></Track.IncreaseRepeatButton>
          <Track.Thumb><Thumb Style="{StaticResource PlScrollThumb}"/></Track.Thumb>
        </Track>
      </Grid>
    </ControlTemplate>
    <ControlTemplate x:Key="PlScrollH" TargetType="ScrollBar">
      <Grid Background="{TemplateBinding Background}">
        <Track x:Name="PART_Track">
          <Track.DecreaseRepeatButton><RepeatButton Style="{StaticResource PlScrollPage}" Command="{x:Static ScrollBar.PageLeftCommand}"/></Track.DecreaseRepeatButton>
          <Track.IncreaseRepeatButton><RepeatButton Style="{StaticResource PlScrollPage}" Command="{x:Static ScrollBar.PageRightCommand}"/></Track.IncreaseRepeatButton>
          <Track.Thumb><Thumb Style="{StaticResource PlScrollThumb}"/></Track.Thumb>
        </Track>
      </Grid>
    </ControlTemplate>
    <Style TargetType="ScrollBar">
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="Width" Value="12"/>
      <Setter Property="MinWidth" Value="12"/>
      <Setter Property="Template" Value="{StaticResource PlScrollV}"/>
      <Style.Triggers>
        <Trigger Property="Orientation" Value="Horizontal">
          <Setter Property="Width" Value="Auto"/>
          <Setter Property="MinWidth" Value="0"/>
          <Setter Property="Height" Value="12"/>
          <Setter Property="MinHeight" Value="12"/>
          <Setter Property="Template" Value="{StaticResource PlScrollH}"/>
        </Trigger>
      </Style.Triggers>
    </Style>
    <Style TargetType="ScrollViewer">
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ScrollViewer">
            <Grid Background="{TemplateBinding Background}">
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
              <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
              <ScrollContentPresenter x:Name="PART_ScrollContentPresenter" Grid.Row="0" Grid.Column="0" Margin="{TemplateBinding Padding}" Content="{TemplateBinding Content}" ContentTemplate="{TemplateBinding ContentTemplate}" CanContentScroll="{TemplateBinding CanContentScroll}"/>
              <ScrollBar x:Name="PART_VerticalScrollBar" Grid.Row="0" Grid.Column="1" Cursor="Arrow" AutomationProperties.AutomationId="VerticalScrollBar" Minimum="0" Maximum="{TemplateBinding ScrollableHeight}" ViewportSize="{TemplateBinding ViewportHeight}" Value="{Binding VerticalOffset, Mode=OneWay, RelativeSource={RelativeSource TemplatedParent}}" Visibility="{TemplateBinding ComputedVerticalScrollBarVisibility}"/>
              <ScrollBar x:Name="PART_HorizontalScrollBar" Grid.Row="1" Grid.Column="0" Orientation="Horizontal" Cursor="Arrow" AutomationProperties.AutomationId="HorizontalScrollBar" Minimum="0" Maximum="{TemplateBinding ScrollableWidth}" ViewportSize="{TemplateBinding ViewportWidth}" Value="{Binding HorizontalOffset, Mode=OneWay, RelativeSource={RelativeSource TemplatedParent}}" Visibility="{TemplateBinding ComputedHorizontalScrollBarVisibility}"/>
            </Grid>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="ProgressBar">
      <Setter Property="Foreground" Value="{DynamicResource Pl.PrimaryBg}"/>
      <Setter Property="Background" Value="{DynamicResource Pl.Surface}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.BtnBorder}"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ProgressBar">
            <Grid>
              <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="3"/>
              <Rectangle x:Name="PART_Track" Margin="2"/>
              <Border x:Name="PART_Indicator" Margin="2" HorizontalAlignment="Left" Background="{TemplateBinding Foreground}" CornerRadius="2"/>
            </Grid>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="GroupBox">
      <Setter Property="Foreground" Value="{DynamicResource Pl.Text}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.Line}"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="10"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="GroupBox">
            <DockPanel>
              <ContentPresenter DockPanel.Dock="Top" ContentSource="Header" Margin="2,0,0,4" TextElement.FontWeight="SemiBold" RecognizesAccessKey="True"/>
              <Border BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="3" Padding="{TemplateBinding Padding}">
                <ContentPresenter/>
              </Border>
            </DockPanel>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="TextBox">
      <Setter Property="Foreground" Value="{DynamicResource Pl.Text}"/>
      <Setter Property="Background" Value="{DynamicResource Pl.Surface}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.BtnBorder}"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="CaretBrush" Value="{DynamicResource Pl.Text}"/>
      <Setter Property="SelectionBrush" Value="{DynamicResource Pl.Accent}"/>
      <Setter Property="Padding" Value="6,4"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TextBox">
            <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="3" SnapsToDevicePixels="True">
              <ScrollViewer x:Name="PART_ContentHost" Focusable="False" HorizontalScrollBarVisibility="Hidden" VerticalScrollBarVisibility="Hidden"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Bd" Property="BorderBrush" Value="{DynamicResource Pl.Accent}"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.5"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="PlToolTip" TargetType="ToolTip">
      <Setter Property="Foreground" Value="{DynamicResource Pl.BtnFg}"/>
      <Setter Property="Background" Value="{DynamicResource Pl.BtnBg}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.BtnBorder}"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="8,5"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ToolTip">
            <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="3" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
              <ContentPresenter/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="ContextMenu">
      <Setter Property="Foreground" Value="{DynamicResource Pl.BtnFg}"/>
      <Setter Property="Background" Value="{DynamicResource Pl.BtnBg}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Pl.BtnBorder}"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="2"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ContextMenu">
            <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="3" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
              <StackPanel IsItemsHost="True" KeyboardNavigation.DirectionalNavigation="Cycle"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="MenuItem">
      <Setter Property="Foreground" Value="{DynamicResource Pl.BtnFg}"/>
      <Setter Property="Padding" Value="12,7"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="MenuItem">
            <Border x:Name="Bd" Background="Transparent" CornerRadius="2" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
              <ContentPresenter ContentSource="Header" RecognizesAccessKey="True"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsHighlighted" Value="True">
                <Setter TargetName="Bd" Property="Background" Value="{DynamicResource Pl.Sel}"/>
                <Setter Property="Foreground" Value="{DynamicResource Pl.SelFg}"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.5"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="{x:Static MenuItem.SeparatorStyleKey}" TargetType="Separator">
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Separator"><Border Height="1" Margin="6,3" Background="{DynamicResource Pl.Line}"/></ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="GridSplitter">
      <Setter Property="FocusVisualStyle" Value="{StaticResource PlFocus}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="GridSplitter">
            <Border Background="Transparent">
              <Rectangle Margin="1" MaxWidth="40" MaxHeight="40" RadiusX="1.5" RadiusY="1.5" Fill="{TemplateBinding Background}"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
'@

# The title bar Palisade draws itself in a dark theme, where the bar Windows gives a desktop program stays light. A
# window definition says <!--PL-FRAME-HEAD--> before its content and <!--PL-FRAME-TAIL--> after it; with the stock
# controls both are replaced by nothing. The bar is hidden until Set-PlWindowChrome shows it.
$script:PlChromeHead = @'
  <Border x:Name="PlChromeFrame" BorderBrush="{DynamicResource Pl.Line}" BorderThickness="0">
    <DockPanel>
      <Grid x:Name="PlChromeBar" DockPanel.Dock="Top" Height="32" Background="{DynamicResource Pl.Header}" Visibility="Collapsed">
        <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
        <Path x:Name="ImgChromeLogo" Grid.Column="0" Width="16" Height="16" Margin="10,0,0,0" Stretch="Uniform" VerticalAlignment="Center" Fill="{DynamicResource Pl.Brand}"/>
        <TextBlock x:Name="TxtChromeTitle" Grid.Column="1" Margin="8,0,0,0" VerticalAlignment="Center" Foreground="{DynamicResource Pl.HeaderFg}" TextTrimming="CharacterEllipsis" Text="{Binding Title, RelativeSource={RelativeSource AncestorType=Window}}"/>
        <StackPanel Grid.Column="2" Orientation="Horizontal">
          <Button x:Name="BtnChromeMin" Style="{StaticResource PlChromeButton}" WindowChrome.IsHitTestVisibleInChrome="True" Content="&#xE921;" ToolTip="Minimize" AutomationProperties.Name="Minimize"/>
          <Button x:Name="BtnChromeMax" Style="{StaticResource PlChromeButton}" WindowChrome.IsHitTestVisibleInChrome="True" Content="&#xE922;" ToolTip="Maximize" AutomationProperties.Name="Maximize"/>
          <Button x:Name="BtnChromeClose" Style="{StaticResource PlChromeClose}" WindowChrome.IsHitTestVisibleInChrome="True" Content="&#xE8BB;" ToolTip="Close" AutomationProperties.Name="Close"/>
        </StackPanel>
      </Grid>
'@
$script:PlChromeTail = @'
    </DockPanel>
  </Border>
'@

function Get-PlThemeColors {
    <#
    .SYNOPSIS
        Returns the colours of one theme by name, in the order of the theme table.
    .DESCRIPTION
        For every theme but Contrast a value is a colour (#RRGGBB or #AARRGGBB). For Contrast it is the name of
        a Windows system colour (Window, WindowText and so on) or Transparent.
    .PARAMETER Theme
        A name of $script:PlThemeNames, in its own letter case.
    #>
    param([string]$Theme)
    $col = [Array]::IndexOf($script:PlThemeNames, $Theme) + 1
    if ($col -lt 1) { throw ("Unknown theme '{0}'." -f $Theme) }
    $map = (New-PlOrderedMap)
    $fields = $script:PlThemeNames.Count + 1
    foreach ($line in $script:PlThemeTable) {
        $p = ([string]$line).Split('|')
        if ($p.Length -ne $fields) { throw ("The theme table row '{0}' does not have {1} fields." -f $line, $fields) }
        $map[$p[0]] = $p[$col]
    }
    return $map
}

function Resolve-PlTheme {
    <#
    .SYNOPSIS
        Picks the theme: the one that was asked for, or the one that fits Windows.
    .DESCRIPTION
        A theme of Get-PlThemeChoices is taken as asked. Anything else follows Windows: a contrast theme wins,
        then the app mode (dark gives Graphite), and Light when Windows does not say.
    .PARAMETER Requested
        Auto or a theme of Get-PlThemeChoices, in any letter case.
    .PARAMETER HighContrast
        True when a Windows contrast theme is on.
    .PARAMETER AppsUseLight
        True when the Windows app mode is light, false when it is dark, $null when Windows does not say.
    #>
    param([string]$Requested = 'Auto', [bool]$HighContrast, $AppsUseLight)
    foreach ($n in @(Get-PlThemeChoices)) {
        if ([string]::Equals($Requested, $n, [StringComparison]::OrdinalIgnoreCase)) { return $n }
    }
    if ($HighContrast) { return 'Contrast' }
    if ($null -ne $AppsUseLight -and -not [bool]$AppsUseLight) { return 'Graphite' }
    return 'Light'
}

function Get-PlThemeVariant {
    <#
    .SYNOPSIS
        Returns which controls a theme uses: Own (Palisade's templates) or Stock (the Windows ones).
    .PARAMETER Theme
        A name of $script:PlThemeNames. A name that is none gets the Windows controls.
    #>
    param([string]$Theme)
    if (-not $Theme) { return 'Stock' }
    $info = $script:PlThemeInfo[$Theme]
    if ($null -ne $info) { return [string]$info.Variant }
    return 'Stock'
}

function Get-PlThemeChoices {
    <#
    .SYNOPSIS
        Returns the themes that can be asked for (-Theme, or the window's list): every theme but Contrast, which
        only follows a Windows contrast theme.
    .PARAMETER Picked
        Only the themes the window offers in its list (Palisade's own controls, which it can switch while open).
    #>
    param([switch]$Picked)
    foreach ($n in @($script:PlThemeInfo.Keys)) {
        if ($n -eq 'Contrast') { continue }
        if ($Picked -and -not [bool]$script:PlThemeInfo[$n].Pick) { continue }
        [string]$n
    }
}

function Test-PlThemeDark {
    <#
    .SYNOPSIS
        Returns $true for a dark theme, which gets Palisade's own title bar.
    .PARAMETER Theme
        A name of $script:PlThemeNames.
    #>
    param([string]$Theme)
    if (-not $Theme) { return $false }
    $info = $script:PlThemeInfo[$Theme]
    return ($null -ne $info -and [bool]$info.Dark)
}

function Get-PlAppsUseLight {
    <#
    .SYNOPSIS
        Reads the Windows app mode of the signed-in user: $true for light, $false for dark, $null when unset.
    .DESCRIPTION
        Settings > Personalization > Colors writes AppsUseLightTheme; SystemUsesLightTheme (the taskbar and Start)
        is the fallback, as in WPF's own theme code. Read-only.
    #>
    $key = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
    foreach ($name in @('AppsUseLightTheme', 'SystemUsesLightTheme')) {
        $v = Get-PlRegValue -Path $key -Name $name
        if ($null -eq $v) { continue }
        try { return ([int]$v -ne 0) } catch { continue }
    }
    return $null
}

function Initialize-PlTheme {
    <#
    .SYNOPSIS
        Sets the theme of this session from what was asked for and from Windows.
    .PARAMETER Requested
        Auto or a theme of Get-PlThemeChoices (-Theme, or the choice in the window).
    #>
    param([string]$Requested = 'Auto')
    Initialize-PlWpf
    $req = 'Auto'
    foreach ($n in @(Get-PlThemeChoices)) {
        if ([string]::Equals($Requested, $n, [StringComparison]::OrdinalIgnoreCase)) { $req = $n }
    }
    $hc = $false
    try { $hc = [bool][System.Windows.SystemParameters]::HighContrast } catch { $hc = $false }
    $script:PlThemeRequested = $req
    $script:PlTheme = Resolve-PlTheme -Requested $req -HighContrast $hc -AppsUseLight (Get-PlAppsUseLight)
}

function Get-PlThemeLabel {
    <#
    .SYNOPSIS
        Returns the theme in use as a phrase for the About text.
    #>
    if (-not $script:PlTheme) { return 'set when the window opens: Light or Graphite after the Windows app mode, or as -Theme says' }
    if ($script:PlTheme -eq 'Contrast') { return 'the Windows contrast theme (system colours, Windows controls)' }
    if ($script:PlThemeRequested -eq 'Auto') { return ($script:PlTheme + ' (follows the Windows app mode)') }
    return ($script:PlTheme + ' (chosen with -Theme or in the window)')
}

function Get-PlThemeArguments {
    <#
    .SYNOPSIS
        Returns the command-line arguments that carry a theme choice to a restarted Palisade.
    .DESCRIPTION
        Nothing for Auto. The value is one of the fixed theme names, never the text that was passed in, so
        nothing a caller supplies reaches the command line of the elevated process.
    .PARAMETER Requested
        Auto or a theme of Get-PlThemeChoices.
    #>
    param([string]$Requested)
    foreach ($n in @(Get-PlThemeChoices)) {
        if ([string]::Equals($Requested, $n, [StringComparison]::OrdinalIgnoreCase)) { return @('-Theme', $n) }
    }
    return @()
}

function Get-PlWindowXaml {
    <#
    .SYNOPSIS
        Puts the base styles and, for Palisade's own controls, the title bar frame into a window definition.
    .PARAMETER Xaml
        The window definition with its three markers.
    .PARAMETER Own
        True for Palisade's own controls (Get-PlThemeVariant gives Own), false for the Windows controls.
    #>
    param([string]$Xaml, [bool]$Own)
    $styles = $script:PlStylesStock
    $head = ''
    $tail = ''
    if ($Own) { $styles = $script:PlStylesOwn; $head = $script:PlChromeHead; $tail = $script:PlChromeTail }
    foreach ($mark in @('<!--PL-BASE-STYLES-->', '<!--PL-FRAME-HEAD-->', '<!--PL-FRAME-TAIL-->')) {
        if ($Xaml.IndexOf($mark, [StringComparison]::Ordinal) -lt 0) { throw ('The window definition lacks the marker {0}.' -f $mark) }
    }
    return $Xaml.Replace('<!--PL-BASE-STYLES-->', $styles).Replace('<!--PL-FRAME-HEAD-->', $head).Replace('<!--PL-FRAME-TAIL-->', $tail)
}

function New-PlThemeBrushes {
    <#
    .SYNOPSIS
        Returns one brush per named colour of a theme.
    .DESCRIPTION
        A fixed colour becomes a frozen brush. For Contrast the brush is the one Windows has for that system
        colour now.
    .PARAMETER Theme
        A name of $script:PlThemeNames.
    #>
    param([string]$Theme)
    $colors = Get-PlThemeColors -Theme $Theme
    $conv = New-Object System.Windows.Media.BrushConverter
    $map = (New-PlOrderedMap)
    foreach ($k in @($colors.Keys)) {
        $v = [string]$colors[$k]
        if ($Theme -eq 'Contrast') {
            if ($v -eq 'Transparent') { $map[$k] = [System.Windows.Media.Brushes]::Transparent; continue }
            $prop = [System.Windows.SystemColors].GetProperty($v + 'Brush')
            if ($null -eq $prop) { throw ("No Windows system colour '{0}' (theme table, {1})." -f $v, $k) }
            $map[$k] = $prop.GetValue($null, $null)
            continue
        }
        $b = $conv.ConvertFromInvariantString($v)
        if ($b.CanFreeze) { $b.Freeze() }
        $map[$k] = $b
    }
    return $map
}

function Get-PlMaximizedInset {
    <#
    .SYNOPSIS
        Returns how far a maximized window reaches past the screen on each side, in WPF units.
    .DESCRIPTION
        Windows lets a maximized window overhang the screen by its resize border and the padding around it. With
        Palisade's own title bar the whole window is content, so the content is moved in by that much.
    #>
    try { return ([double][System.Windows.SystemParameters]::WindowResizeBorderThickness.Left + 4.0) }
    catch { return 8.0 }
}

function Update-PlChromeState {
    <#
    .SYNOPSIS
        Fits Palisade's own title bar to the state of its window: the edge, the inset when maximized and the
        maximize or restore button.
    .PARAMETER Window
        The window.
    #>
    param($Window)
    if ($null -eq $Window) { return }
    $frame = $Window.FindName('PlChromeFrame')
    $max = $Window.FindName('BtnChromeMax')
    if ($null -eq $frame -or $null -eq $max) { return }
    $chrome = [System.Windows.Shell.WindowChrome]::GetWindowChrome($Window)
    $isMax = ($Window.WindowState -eq [System.Windows.WindowState]::Maximized)
    $pad = 0.0
    $edge = 0.0
    if ($null -ne $chrome) {
        if ($isMax) { $pad = Get-PlMaximizedInset } else { $edge = 1.0 }
        # Windows takes the top of the window, down to the resize border (6) plus CaptionHeight, for the caption.
        # The bar is 32 high and, when maximized, starts below the part of the window that lies above the screen.
        try { $chrome.CaptionHeight = 26.0 + $pad } catch { }
    }
    $frame.Padding = New-Object System.Windows.Thickness($pad)
    $frame.BorderThickness = New-Object System.Windows.Thickness($edge)
    $glyph = 0xE922
    $name = 'Maximize'
    if ($isMax) { $glyph = 0xE923; $name = 'Restore' }
    $max.Content = [string][char]$glyph
    $max.ToolTip = $name
    [System.Windows.Automation.AutomationProperties]::SetName($max, $name)
}

function Set-PlWindowChrome {
    <#
    .SYNOPSIS
        Switches Palisade's own title bar of a window on or off.
    .DESCRIPTION
        On: the window keeps its frame for resizing and snapping, its caption is the bar Palisade draws. Off:
        the title bar of Windows is back. When Windows refuses, the title bar of Windows stays and the reason
        is logged; the window works either way.
    .PARAMETER Window
        The window.
    .PARAMETER On
        True for Palisade's own title bar.
    #>
    param($Window, [bool]$On)
    if ($null -eq $Window) { return }
    $bar = $Window.FindName('PlChromeBar')
    if ($null -eq $bar) { return }
    try {
        if ($On) {
            $chrome = New-Object System.Windows.Shell.WindowChrome
            $chrome.CaptionHeight = 26.0
            $chrome.ResizeBorderThickness = New-Object System.Windows.Thickness(6.0)
            # A frame of one pixel that the content covers: Windows then still draws the shadow around the window.
            $chrome.GlassFrameThickness = New-Object System.Windows.Thickness(0.0, 0.0, 0.0, 1.0)
            $chrome.CornerRadius = New-Object System.Windows.CornerRadius(0.0)
            $chrome.UseAeroCaptionButtons = $false
            [System.Windows.Shell.WindowChrome]::SetWindowChrome($Window, $chrome)
            $bar.Visibility = [System.Windows.Visibility]::Visible
        }
        else {
            [System.Windows.Shell.WindowChrome]::SetWindowChrome($Window, $null)
            $bar.Visibility = [System.Windows.Visibility]::Collapsed
        }
    }
    catch {
        $bar.Visibility = [System.Windows.Visibility]::Collapsed
        try { [System.Windows.Shell.WindowChrome]::SetWindowChrome($Window, $null) } catch { }
        Write-PlLog ('The own title bar could not be set; the title bar of Windows stays: ' + $_.Exception.Message) 'Warn'
    }
    Update-PlChromeState -Window $Window
}

# The logo: five pointed stakes joined by a rail, cut to the outline of a shield (tools/logo_src.py, which also writes
# docs/screens/logo.svg). PlLogoPath is its outline as WPF path markup in a 24 x 24 box: the window draws it in the
# header, the About window and Palisade's own title bar, filled with a colour of the theme. PlLogoIco is a Windows
# icon (.ico, base64) drawn from the same outline, for the title bar Windows draws, the taskbar and Alt+Tab.
$script:PlLogoPath = '__LOGO_PATH__'
$script:PlLogoIco = '__LOGO_ICO__'
$script:PlLogoIcon = $null

function Get-PlLogoIcon {
    <#
    .SYNOPSIS
        Returns the window icon, read once from the icon file in the script; $null when it cannot be read.
    .DESCRIPTION
        The icon is an icon file on purpose. Given any other picture, WPF makes the icon by drawing that picture
        off screen with RenderTargetBitmap. On the Windows 10 test VM, while its Remote Desktop session was
        disconnected, that drew nothing: a window given the outline as a picture got icons of 16 and 32 pixels with
        no pixel set. The frames of an icon file are used as they are: WPF picks the one that fits
        the size Windows asks for. A failure is logged once and the window opens without an icon.
    #>
    if ($null -eq $script:PlLogoIcon) {
        try {
            $stream = New-Object System.IO.MemoryStream(, [Convert]::FromBase64String($script:PlLogoIco))
            $decoder = New-Object System.Windows.Media.Imaging.IconBitmapDecoder($stream, [System.Windows.Media.Imaging.BitmapCreateOptions]::None,
                [System.Windows.Media.Imaging.BitmapCacheOption]::OnLoad)
            $script:PlLogoIcon = $decoder.Frames[0]
        }
        catch {
            Write-PlLog -Level Warn -Message ('The window icon could not be read: {0}' -f $_.Exception.Message)
            $script:PlLogoIcon = $false
        }
    }
    if ($script:PlLogoIcon -is [System.Windows.Media.ImageSource]) { return $script:PlLogoIcon }
    return $null
}

function Set-PlWindowLogo {
    <#
    .SYNOPSIS
        Gives a window the icon, and the outline of the logo to each of its logo shapes (ImgLogo, ImgChromeLogo).
    .DESCRIPTION
        The window definitions leave the shapes empty, so the outline is written once in the script. Each shape
        has its own fill, a named colour of the theme, so the logo follows the theme like the text beside it.
    .PARAMETER Window
        The window, as XamlReader.Load returned it.
    #>
    param($Window)
    $icon = Get-PlLogoIcon
    if ($null -ne $icon) { $Window.Icon = $icon }
    $outline = [System.Windows.Media.Geometry]::Parse($script:PlLogoPath)
    $outline.Freeze()
    foreach ($name in @('ImgLogo', 'ImgChromeLogo')) {
        $shape = $Window.FindName($name)
        if ($null -ne $shape) { $shape.Data = $outline }
    }
}

function Connect-PlChrome {
    <#
    .SYNOPSIS
        Wires the three buttons of Palisade's own title bar and keeps the bar in step with the window state.
    .PARAMETER Window
        The window.
    #>
    param($Window)
    $min = $Window.FindName('BtnChromeMin')
    $max = $Window.FindName('BtnChromeMax')
    $close = $Window.FindName('BtnChromeClose')
    if ($null -eq $min -or $null -eq $max -or $null -eq $close) { return }
    $min.Add_Click({
            $w = [System.Windows.Window]::GetWindow($this)
            if ($null -ne $w) { $w.WindowState = [System.Windows.WindowState]::Minimized }
        })
    $max.Add_Click({
            $w = [System.Windows.Window]::GetWindow($this)
            if ($null -eq $w) { return }
            if ($w.WindowState -eq [System.Windows.WindowState]::Maximized) { $w.WindowState = [System.Windows.WindowState]::Normal }
            else { $w.WindowState = [System.Windows.WindowState]::Maximized }
        })
    $close.Add_Click({
            $w = [System.Windows.Window]::GetWindow($this)
            if ($null -ne $w) { $w.Close() }
        })
    $Window.Add_StateChanged({ Update-PlChromeState -Window $this })
}

function Set-PlWindowTheme {
    <#
    .SYNOPSIS
        Gives a window the colours of a theme, and Palisade's own title bar in a dark theme.
    .DESCRIPTION
        The window refers to every colour by name; this puts the brush of each name into the window's
        resources, where a later call replaces it and the window follows at once.
    .PARAMETER Window
        The window.
    .PARAMETER Theme
        A name of $script:PlThemeNames.
    #>
    param($Window, [string]$Theme)
    $brushes = New-PlThemeBrushes -Theme $Theme
    foreach ($k in @($brushes.Keys)) { $Window.Resources[('Pl.' + [string]$k)] = $brushes[$k] }
    Set-PlWindowChrome -Window $Window -On (Test-PlThemeDark -Theme $Theme)
}

function Set-PlThemeChoice {
    <#
    .SYNOPSIS
        Applies the theme picked in the window (Follow Windows, or a theme of Get-PlThemeChoices -Picked) to the
        main window at once.
    .PARAMETER Index
        The position of the choice in the list.
    #>
    param([int]$Index)
    $names = @('Auto') + @(Get-PlThemeChoices -Picked)
    if ($Index -lt 0 -or $Index -ge $names.Count) { return }
    try {
        Initialize-PlTheme -Requested $names[$Index]
        Set-PlWindowTheme -Window $script:Ui.Window -Theme $script:PlTheme
    }
    catch { Show-PlError $_ }
}

function Test-PlMotion {
    <#
    .SYNOPSIS
        Returns $true when Palisade may animate: Windows animates inside windows, the session is local and the
        graphics card does the drawing.
    #>
    try {
        if (-not [System.Windows.SystemParameters]::ClientAreaAnimation) { return $false }
        if ([System.Windows.SystemParameters]::IsRemoteSession) { return $false }
        # Drawn in software (Initialize-PlWpf), whatever the tier says: every step of an animation costs processor time.
        if ([System.Windows.Media.RenderOptions]::ProcessRenderMode -eq [System.Windows.Interop.RenderMode]::SoftwareOnly) { return $false }
        return (([int][System.Windows.Media.RenderCapability]::Tier -shr 16) -gt 0)
    }
    catch { return $false }
}

function Start-PlEntrance {
    <#
    .SYNOPSIS
        Lets an element fade in, rising a few pixels or growing slightly, when motion is allowed.
    .DESCRIPTION
        The animation ends at the values the element already has and then lets go of them, so nothing stays
        animated. Without motion the element simply shows.
    .PARAMETER Element
        The element to bring in.
    .PARAMETER Ms
        Duration in milliseconds.
    .PARAMETER Rise
        Pixels the element starts below its place (0 for none).
    .PARAMETER Scale
        Size the element starts at, 1 being its own size.
    #>
    param($Element, [int]$Ms = 140, [double]$Rise = 0, [double]$Scale = 1)
    if ($Element -isnot [System.Windows.UIElement]) { return }
    if (-not (Test-PlMotion)) { return }
    try {
        $dur = New-Object System.Windows.Duration ([TimeSpan]::FromMilliseconds($Ms))
        $stop = [System.Windows.Media.Animation.FillBehavior]::Stop
        $fade = New-Object System.Windows.Media.Animation.DoubleAnimation
        $fade.From = 0.0
        $fade.To = 1.0
        $fade.Duration = $dur
        $fade.FillBehavior = $stop
        $fade.EasingFunction = New-Object System.Windows.Media.Animation.CubicEase
        if ($Rise -ne 0) {
            $shift = New-Object System.Windows.Media.TranslateTransform
            $Element.RenderTransform = $shift
            $move = New-Object System.Windows.Media.Animation.DoubleAnimation
            $move.From = $Rise
            $move.To = 0.0
            $move.Duration = $dur
            $move.FillBehavior = $stop
            $move.EasingFunction = New-Object System.Windows.Media.Animation.CubicEase
            $shift.BeginAnimation([System.Windows.Media.TranslateTransform]::YProperty, $move)
        }
        elseif ($Scale -ne 1) {
            $size = New-Object System.Windows.Media.ScaleTransform
            $Element.RenderTransformOrigin = New-Object System.Windows.Point(0.5, 0.5)
            $Element.RenderTransform = $size
            $grow = New-Object System.Windows.Media.Animation.DoubleAnimation
            $grow.From = $Scale
            $grow.To = 1.0
            $grow.Duration = $dur
            $grow.FillBehavior = $stop
            $grow.EasingFunction = New-Object System.Windows.Media.Animation.CubicEase
            $size.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $grow)
            $size.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $grow)
        }
        $Element.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $fade)
    }
    catch { Write-PlLog ('An entrance animation was skipped: ' + $_.Exception.Message) 'Warn' }
}

function Set-PlProgress {
    <#
    .SYNOPSIS
        Sets a progress bar, gliding to a higher value when motion is allowed.
    .DESCRIPTION
        The value of the bar is set at once; only what is drawn glides from the old value to the new one, and a
        new value takes over a glide that is still running. A lower value (a new task) shows at once.
    .PARAMETER Bar
        The progress bar.
    .PARAMETER Value
        The new value.
    #>
    param($Bar, [double]$Value)
    if ($null -eq $Bar) { return }
    $prop = [System.Windows.Controls.Primitives.RangeBase]::ValueProperty
    $from = [double]$Bar.Value
    try { $Bar.BeginAnimation($prop, $null) } catch { }
    $Bar.Value = $Value
    if ($Value -le $from -or -not (Test-PlMotion)) { return }
    try {
        $glide = New-Object System.Windows.Media.Animation.DoubleAnimation
        $glide.From = $from
        $glide.To = $Value
        $glide.Duration = New-Object System.Windows.Duration ([TimeSpan]::FromMilliseconds(200))
        $glide.FillBehavior = [System.Windows.Media.Animation.FillBehavior]::Stop
        $Bar.BeginAnimation($prop, $glide)
    }
    catch { }
}
#endregion
