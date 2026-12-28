package com.sesame.app.ui

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import com.sesame.app.R
import com.sesame.app.domain.model.DitingVariant

/** Garnet-facing label for a Diting variant; internal route names stay in code. */
@Composable
internal fun ditingVariantLabel(variant: DitingVariant): String = stringResource(
    when (variant) {
        DitingVariant.ROOTSERVER -> R.string.route_matrix_garnet_rootserver
        DitingVariant.KSU_HANDOFF -> R.string.route_matrix_garnet_ksu
    },
)

@Composable
internal fun ditingVariantSummary(variant: DitingVariant): String = stringResource(
    when (variant) {
        DitingVariant.ROOTSERVER -> R.string.route_matrix_garnet_rootserver_summary
        DitingVariant.KSU_HANDOFF -> R.string.route_matrix_garnet_ksu_summary
    },
)
