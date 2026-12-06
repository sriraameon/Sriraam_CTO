import React, { useState } from 'react';
import { AlertTriangle, LogOut, ShieldCheck } from 'lucide-react';
import { AppProvider, useApp } from './contexts/AppContext';
import { ChatsView } from './components/ChatsView';
import { ContactsView } from './components/ContactsView';
import { ErrorBoundary } from './components/ErrorBoundary';
import { FounderDashboard } from './components/FounderDashboard';
import { HomeWorkspace } from './components/HomeWorkspace';
import { InfinityLogo } from './components/InfinityLogo';
import { LandingPage } from './components/LandingPage';
import { LoadingScreen } from './components/LoadingScreen';
import { LockView } from './components/LockView';
import { Navigation } from './components/Navigation';
import { ProfileView } from './components/ProfileView';
import { PublicProfileModal } from './components/PublicProfileModal';
import { ReentryGateModal } from './components/ReentryGateModal';
import { SettingsView } from './components/SettingsView';
import { ChatRecord } from './types';

function CompleteProfileGate() {
  const { firebaseUser, completeMissingProfile, logout, authActionBusy } = useApp();
  const [displayName, setDisplayName] = useState(firebaseUser?.displayName || '');
  const [username, setUsername] = useState('');
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await completeMissingProfile({ username, displayName });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save profile.');
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-black p-6 text-white">
      <div className="glass-panel-elevated w-full max-w-md rounded-3xl p-7">
        <div className="flex items-center gap-3">
          <InfinityLogo size={26} />
          <div>
            <h1 className="font-display text-lg font-semibold text-white">
              Complete Your Profile
            </h1>
            <p className="text-xs text-neutral-400">
              {firebaseUser?.email} · Finish setting up your MESSEЕJI profile
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label
              htmlFor="complete-display"
              className="mb-1.5 block text-xs font-medium text-neutral-400"
            >
              Display Name
            </label>
            <input
              id="complete-display"
              type="text"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder="Your name"
              maxLength={64}
              disabled={authActionBusy}
              className="glass-input min-h-[44px] w-full rounded-xl px-4 text-sm"
            />
          </div>

          <div>
            <label
              htmlFor="complete-username"
              className="mb-1.5 block text-xs font-medium text-neutral-400"
            >
              Unique Username
            </label>
            <input
              id="complete-username"
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value.replace(/\s+/g, ''))}
              placeholder="letters, numbers, underscores"
              maxLength={24}
              disabled={authActionBusy}
              className="glass-input font-mono min-h-[44px] w-full rounded-xl px-4 text-sm"
            />
          </div>

          {error && (
            <div className="rounded-xl border border-white/20 bg-white/5 px-3.5 py-2.5 text-xs text-neutral-200">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={authActionBusy}
            className="liquid-btn-primary flex min-h-[44px] w-full items-center justify-center gap-2 rounded-xl px-5 text-sm font-semibold disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4" />
            <span>{authActionBusy ? 'Saving Profile...' : 'Save & Continue'}</span>
          </button>

          <button
            type="button"
            disabled={authActionBusy}
            onClick={() => void logout()}
            className="liquid-btn-ghost flex min-h-[42px] w-full items-center justify-center gap-2 rounded-xl text-xs font-medium text-neutral-200"
          >
            <LogOut className="h-3.5 w-3.5" />
            <span>Sign Out</span>
          </button>
        </form>
      </div>
    </div>
  );
}

function AppShell() {
  const {
    authBooting,
    firebaseUser,
    profile,
    profileLoading,
    workspaceError,
    clearWorkspaceError,
    sessionNotice,
    clearSessionNotice,
    logout,
    founderToken,
    activeTab,
    setActiveTab,
    setSelectedChatId,
    lockedChatIds,
    authorizedLockedChatId,
    sealChatLock,
  } = useApp();

  if (authBooting) {
    return <LoadingScreen label="Initializing MESSEЕJI 2.0" />;
  }

  if (founderToken) {
    return <FounderDashboard />;
  }

  if (!firebaseUser) {
    return (
      <>
        {sessionNotice && (
          <div className="fixed left-1/2 top-4 z-50 flex w-[92%] max-w-md -translate-x-1/2 items-center justify-between gap-3 rounded-2xl border border-white/25 bg-black/90 px-4 py-3 text-xs text-white backdrop-blur-2xl">
            <span>{sessionNotice}</span>
            <button
              type="button"
              onClick={clearSessionNotice}
              className="rounded-lg bg-white/10 px-2.5 py-1 text-[11px] font-medium hover:bg-white/20"
            >
              Dismiss
            </button>
          </div>
        )}
        <LandingPage />
      </>
    );
  }

  if (workspaceError) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#030304] p-6 text-white">
        <div className="glass-panel-elevated w-full max-w-lg rounded-3xl p-7">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-2xl border border-white/20 bg-white/10">
              <AlertTriangle className="h-5 w-5 text-white" />
            </div>
            <div>
              <h1 className="font-display text-lg font-semibold text-white">
                Database Connection Issue
              </h1>
              <p className="text-xs text-neutral-400">{firebaseUser.email}</p>
            </div>
          </div>
          <p className="mt-4 text-sm leading-relaxed text-neutral-300">{workspaceError}</p>
          <div className="mt-6 flex flex-wrap gap-3">
            <button
              type="button"
              onClick={clearWorkspaceError}
              className="liquid-btn-primary min-h-[42px] rounded-xl px-5 text-xs font-semibold"
            >
              Retry
            </button>
            <button
              type="button"
              onClick={() => void logout()}
              className="liquid-btn-ghost flex min-h-[42px] items-center gap-2 rounded-xl px-5 text-xs font-medium text-white"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span>Sign Out</span>
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (profileLoading) {
    return <LoadingScreen label="Loading workspace" />;
  }

  if (!profile) {
    return <CompleteProfileGate />;
  }

  const openChatFromAnywhere = (chat: ChatRecord) => {
    if (lockedChatIds.includes(chat.id) && authorizedLockedChatId !== chat.id) {
      void sealChatLock();
    }
    setSelectedChatId(chat.id);
    setActiveTab('chats');
  };

  return (
    <div className="flex min-h-screen bg-[#030304] text-white">
      <Navigation />
      <main className="min-w-0 flex-1 overflow-y-auto">
        {activeTab === 'home' && <HomeWorkspace onOpenChat={openChatFromAnywhere} />}
        {activeTab === 'chats' && <ChatsView />}
        {activeTab === 'contacts' && <ContactsView onOpenChat={openChatFromAnywhere} />}
        {activeTab === 'lock' && <LockView />}
        {activeTab === 'profile' && <ProfileView />}
        {activeTab === 'settings' && <SettingsView />}
      </main>
      <PublicProfileModal onOpenChat={openChatFromAnywhere} />
      <ReentryGateModal />
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <AppProvider>
        <AppShell />
      </AppProvider>
    </ErrorBoundary>
  );
}
