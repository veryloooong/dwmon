import { Assistant } from "./Assistant"
import { useState, type ReactNode } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import {
  ActionIcon,
  AppShell,
  Box,
  Button,
  Group,
  Indicator,
  NavLink,
  Popover,
  Stack,
  Text,
  Tooltip,
  useMantineColorScheme,
} from "@mantine/core"
import { useDisclosure } from "@mantine/hooks"
import { Spotlight, spotlight, type SpotlightActionData } from "@mantine/spotlight"
import {
  Activity,
  Bell,
  Database,
  FileSearch,
  FolderArchive,
  History,
  LayoutDashboard,
  Menu as MenuIcon,
  Moon,
  Search,
  Settings,
  Shield,
  Sun,
  User,
  UserCog,
  Users,
} from "lucide-react"
import { Link, useLocation, useNavigate } from "react-router-dom"

import { apiFetch } from "../api/client"
import { unreadNotificationsOptions } from "../api/notifications"
import type { OverviewStatsOut } from "../api/types"
import { useAuth } from "../auth/AuthContext"
import { MarkAllNotificationsButton } from "./MarkAllNotificationsButton"
import { StatusPill } from "./SeverityPill"

const NAV_SECTIONS = [
  {
    title: "Features",
    items: [
      { label: "Overview", to: "/", icon: LayoutDashboard },
      { label: "Findings", to: "/findings", icon: Shield },
      { label: "Accounts", to: "/accounts", icon: Users },
      { label: "Runs", to: "/runs", icon: Activity },
      { label: "Artifacts", to: "/artifacts", icon: FolderArchive },
      { label: "Notifications", to: "/notifications", icon: Bell },
    ],
  },
  {
    title: "System",
    items: [
      { label: "Sources", to: "/sources", icon: Database },
      { label: "Users", to: "/users", icon: UserCog },
      { label: "Settings", to: "/settings", icon: Settings },
      { label: "Audit log", to: "/audit", icon: History },
    ],
  },
]

export function AppShellLayout({ children }: { children: ReactNode }) {
  const [opened, { toggle }] = useDisclosure(true)
  const [bellOpen, setBellOpen] = useState(false)
  const [markReadError, setMarkReadError] = useState(false)
  const { colorScheme, setColorScheme } = useMantineColorScheme()
  const { user, logout, isAdmin, canTriage } = useAuth()
  const [signingOut, setSigningOut] = useState(false)
  const [signOutFailed, setSignOutFailed] = useState(false)

  const handleSignOut = async () => {
    setSigningOut(true)
    setSignOutFailed(false)
    try {
      await logout()
    } catch {
      setSignOutFailed(true)
    } finally {
      setSigningOut(false)
    }
  }
  const location = useLocation()
  const navigate = useNavigate()
  const queryClient = useQueryClient()

  const { data: unreadData } = useQuery({
    ...unreadNotificationsOptions(user?.id),
    refetchInterval: 30_000,
  })

  const { data: headerStats } = useQuery({
    queryKey: ["overview", "stats"],
    queryFn: () => apiFetch<OverviewStatsOut>("/overview/stats"),
    refetchInterval: 15_000,
    refetchIntervalInBackground: true,
    enabled: Boolean(user),
  })

  const unreadItems = unreadData?.items ?? []
  const unreadCount = unreadData?.total ?? 0
  const runningJobs = headerStats?.running_jobs ?? 0
  const nextScheme = colorScheme === "dark" ? "light" : "dark"
  const toggleLabel = colorScheme === "dark" ? "Switch to light mode" : "Switch to dark mode"

  const markReadInPlace = async (id: string) => {
    setMarkReadError(false)
    try {
      await apiFetch(`/notifications/${id}/read`, { method: "PATCH" })
      await queryClient.invalidateQueries({ queryKey: ["notifications", user?.id] })
    } catch {
      setMarkReadError(true)
    }
  }

  const visibleNavSections = NAV_SECTIONS.map((section) => ({
    ...section,
    items: section.items.filter(
      (item) =>
        ((item.to !== "/audit" && item.to !== "/users" && item.to !== "/settings") || isAdmin) &&
        (item.to !== "/artifacts" || canTriage),
    ),
  })).filter((section) => section.items.length > 0)

  const visibleNavItems = visibleNavSections.flatMap((section) => section.items)

  const spotlightActions: SpotlightActionData[] = [
    ...visibleNavItems.map((item) => ({
      id: item.to,
      label: item.label,
      description: `Open ${item.label} view`,
      onClick: () => navigate(item.to),
      leftSection: <item.icon size={16} />,
    })),
    {
      id: "filter-p1",
      label: "P1 Candidates",
      description: "Filter Findings to severity=p1_candidate",
      onClick: () => navigate("/findings?severity=p1_candidate"),
      leftSection: <FileSearch size={16} />,
    },
  ]

  return (
    <>
      <Spotlight
        actions={spotlightActions}
        nothingFound="No matching views..."
        highlightQuery
        searchProps={{
          leftSection: <Search size={16} />,
          placeholder: "Jump to view or filter...",
        }}
      />
      <AppShell
        header={{ height: 48 }}
        navbar={{ width: 220, breakpoint: "sm", collapsed: { desktop: !opened, mobile: !opened } }}
        padding="md"
        styles={{
          main: { backgroundColor: "var(--dw-bg)", minHeight: "100vh" },
          header: { backgroundColor: "var(--dw-surface)", borderBottom: "1px solid var(--dw-border)" },
          navbar: { backgroundColor: "var(--dw-surface)", borderRight: "1px solid var(--dw-border)" },
        }}
      >
        <AppShell.Header>
          <Group h="100%" px="sm" justify="space-between" wrap="nowrap">
            <Group gap="xs" wrap="nowrap">
              <ActionIcon variant="subtle" onClick={toggle} aria-label="Toggle navigation">
                <MenuIcon size={16} />
              </ActionIcon>
              <Text
                component={Link}
                to="/"
                fw={700}
                size="sm"
                className="dw-mono"
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "var(--mantine-spacing-xs)",
                  letterSpacing: "0.06em",
                  color: "inherit",
                  textDecoration: "none",
                }}
              >
                <img src="/favicon.svg" alt="" width={24} height={24} />
                DWMON
              </Text>
            </Group>

            <Group gap="xs" wrap="nowrap">
              <Box
                role="status"
                aria-label="Running jobs"
                className="dw-pill dw-mono"
                style={{
                  borderColor: runningJobs > 0 ? "var(--dw-accent)" : "var(--dw-border)",
                  color: runningJobs > 0 ? "var(--dw-accent)" : "var(--dw-text-muted)",
                  gap: 4,
                }}
              >
                {runningJobs} running
              </Box>

              <Button
                size="xs"
                variant="default"
                leftSection={<Search size={13} />}
                onClick={() => spotlight.open()}
                style={{ borderColor: "var(--dw-border)", backgroundColor: "var(--dw-surface-elevated)" }}
              >
                Quick jump (Ctrl+K)
              </Button>

              {canTriage && <Assistant key={user?.id} admin={isAdmin} />}
              <Popover
                opened={bellOpen}
                onChange={(next) => {
                  setBellOpen(next)
                  if (!next) setMarkReadError(false)
                }}
                width={340}
                position="bottom-end"
                shadow="md"
              >
                <Popover.Target>
                  <Tooltip label="Notification bell">
                    <Indicator label={unreadCount} size={14} disabled={unreadCount === 0} color="cyan">
                      <ActionIcon
                        variant="subtle"
                        aria-label="Notification bell"
                        onClick={() => setBellOpen((o) => !o)}
                      >
                        <Bell size={16} />
                      </ActionIcon>
                    </Indicator>
                  </Tooltip>
                </Popover.Target>
                <Popover.Dropdown role="dialog" aria-label="Unread notifications" p="sm">
                  <Stack gap="xs">
                    <Group justify="space-between">
                      <Text size="xs" fw={700} tt="uppercase">
                        Unread notifications ({unreadCount})
                      </Text>
                      <Group gap={4}>
                        <MarkAllNotificationsButton unreadCount={unreadCount} />
                        <Button
                          size="compact-xs"
                          variant="subtle"
                          onClick={() => {
                            setBellOpen(false)
                            navigate("/notifications")
                          }}
                        >
                          View all
                        </Button>
                      </Group>
                    </Group>
                    {markReadError && (
                      <Text role="alert" size="xs" c="red">
                        Could not mark notification as read. Try again.
                      </Text>
                    )}
                    {unreadItems.length === 0 ? (
                      <Text size="xs" c="dimmed">
                        All caught up.
                      </Text>
                    ) : (
                      unreadItems.map((n) => (
                        <Box key={n.id} className="dw-panel" p="xs">
                          <Group justify="space-between" align="flex-start" wrap="nowrap" gap="xs">
                            <Stack gap={2} style={{ minWidth: 0 }}>
                              <Group gap={6} wrap="nowrap">
                                <StatusPill status={n.level} />
                                <Text size="xs" fw={600} truncate>
                                  {n.title}
                                </Text>
                              </Group>
                              <Text size="xs" c="dimmed" lineClamp={2}>
                                {n.body}
                              </Text>
                            </Stack>
                            {canTriage && (
                              <Button
                                size="compact-xs"
                                variant="light"
                                color="cyan"
                                onClick={() => void markReadInPlace(n.id)}
                                style={{ flexShrink: 0 }}
                              >
                                Mark as read
                              </Button>
                            )}
                          </Group>
                        </Box>
                      ))
                    )}
                  </Stack>
                </Popover.Dropdown>
              </Popover>

              <Tooltip label={toggleLabel}>
                <ActionIcon
                  variant="subtle"
                  aria-label={toggleLabel}
                  onClick={() => setColorScheme(nextScheme)}
                >
                  {colorScheme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
                </ActionIcon>
              </Tooltip>
            </Group>
          </Group>
        </AppShell.Header>

        <AppShell.Navbar p="xs">
          <Box style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", height: "100%" }}>
            <Stack gap="md">
              {visibleNavSections.map((section, idx) => (
                <Box
                  key={section.title}
                  pt={idx > 0 ? "xs" : 0}
                  style={idx > 0 ? { borderTop: "1px solid var(--dw-border)" } : undefined}
                >
                  <Text
                    size="xs"
                    fw={600}
                    tt="uppercase"
                    px={10}
                    mb={4}
                    style={{
                      fontSize: 10.5,
                      letterSpacing: "0.06em",
                      color: "var(--dw-text-muted)",
                    }}
                  >
                    {section.title}
                  </Text>
                  <Box style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                    {section.items.map((item) => {
                      const active =
                        item.to === "/" ? location.pathname === "/" : location.pathname.startsWith(item.to)
                      return (
                        <NavLink
                          key={item.to}
                          component={Link}
                          to={item.to}
                          label={item.label}
                          leftSection={<item.icon size={15} />}
                          active={active}
                          color="cyan"
                          styles={{
                            root: { borderRadius: 5, fontSize: 13, fontWeight: active ? 600 : 400 },
                          }}
                        />
                      )
                    })}
                  </Box>
                </Box>
              ))}
            </Stack>

            <Box
              pt="xs"
              mt="xs"
              style={{
                borderTop: "1px solid var(--dw-border)",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
              }}
            >
              <Group gap={6} wrap="nowrap" style={{ minWidth: 0 }}>
                <User size={15} style={{ flexShrink: 0, color: "var(--dw-text-muted)" }} />
                <Text size="xs" fw={500} className="dw-mono" truncate>
                  {user?.username ?? "user"}
                </Text>
              </Group>
              <Button
                size="compact-xs"
                variant="subtle"
                color="red"
                loading={signingOut}
                onClick={handleSignOut}
                style={{ flexShrink: 0 }}
              >
                Sign out
              </Button>
            </Box>
            {signOutFailed && <Text role="alert" size="xs" c="red">Sign-out failed. Try again.</Text>}
          </Box>
        </AppShell.Navbar>

        <AppShell.Main>{children}</AppShell.Main>
      </AppShell>
    </>
  )
}
