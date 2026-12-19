package com.yueguard.android

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import com.yueguard.android.guard.GuardKeepAliveService
import com.yueguard.android.guard.GuardServiceLocator
import com.yueguard.android.guard.GuardedVisibilityPolicy
import com.yueguard.android.guard.RecentsVisibilityHelper
import com.yueguard.android.ui.AppMode
import com.yueguard.android.ui.AppUiState
import com.yueguard.android.ui.AppViewModel
import com.yueguard.android.ui.GuardedScreen
import com.yueguard.android.ui.GuardianShell
import com.yueguard.android.ui.OnboardingScreen
import com.yueguard.android.ui.YueGuardTheme

class MainActivity : ComponentActivity() {

    private lateinit var viewModel: AppViewModel

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        val store = requireNotNull(GuardServiceLocator.localStore) { "LocalStore not initialized" }
        val client = requireNotNull(GuardServiceLocator.client) { "YueGuardClient not initialized" }
        val coordinator = requireNotNull(GuardServiceLocator.coordinator) { "GuardCoordinator not initialized" }

        viewModel = GuardServiceLocator.getOrCreateAppViewModel(
            store = store,
            client = client,
            coordinator = coordinator,
        )

        setContent {
            val uiState by viewModel.state.collectAsState()
            LaunchedEffect(
                uiState.appMode,
                uiState.guardSnapshot.paired,
                uiState.persistentNotification,
                uiState.hideFromRecents,
            ) {
                syncGuardedVisibility(uiState)
            }
            YueGuardTheme(
                themeMode = uiState.themeMode,
                dynamicColor = uiState.dynamicColor,
            ) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    when (uiState.appMode) {
                        AppMode.ONBOARDING -> OnboardingScreen(uiState, viewModel)
                        AppMode.GUARDIAN -> GuardianShell(uiState, viewModel)
                        AppMode.GUARDED -> GuardedScreen(uiState, viewModel)
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (::viewModel.isInitialized) {
            viewModel.refreshGuardedPermissions()
            syncGuardedVisibility(viewModel.state.value)
        }
    }

    override fun onPause() {
        if (::viewModel.isInitialized) {
            val uiState = viewModel.state.value
            RecentsVisibilityHelper.apply(
                activity = this,
                exclude = GuardedVisibilityPolicy.shouldExcludeFromRecents(
                    isGuardedMode = uiState.appMode == AppMode.GUARDED,
                    paired = uiState.guardSnapshot.paired,
                    hideFromRecentsEnabled = uiState.hideFromRecents,
                ),
            )
        }
        super.onPause()
    }

    private fun syncGuardedVisibility(uiState: AppUiState) {
        val isGuardedPaired = uiState.appMode == AppMode.GUARDED && uiState.guardSnapshot.paired
        RecentsVisibilityHelper.apply(
            activity = this,
            exclude = GuardedVisibilityPolicy.shouldExcludeFromRecents(
                isGuardedMode = uiState.appMode == AppMode.GUARDED,
                paired = uiState.guardSnapshot.paired,
                hideFromRecentsEnabled = uiState.hideFromRecents,
            ),
        )
        GuardKeepAliveService.sync(
            context = this,
            enabled = uiState.persistentNotification,
            guardedPaired = isGuardedPaired,
        )
    }
}
