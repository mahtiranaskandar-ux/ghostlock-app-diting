package com.sesame.app.ui

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import com.sesame.app.R
import com.sesame.app.domain.model.Cve99491Variant

/** Garnet-facing label for a Garnet/Diting variant; internal route names stay in code. */
@Composable
internal fun cve99491VariantLabel(variant: Cve99491Variant): String = stringResource(
    when (variant) {
        Cve99491Variant.ROOTSERVER -> R.string.route_matrix_garnet_rootserver
        Cve99491Variant.KSU_HANDOFF -> R.string.route_matrix_garnet_ksu
    },
)

@Composable
internal fun cve99491VariantSummary(variant: Cve99491Variant): String = stringResource(
    when (variant) {
        Cve99491Variant.ROOTSERVER -> R.string.route_matrix_garnet_rootserver_summary
        Cve99491Variant.KSU_HANDOFF -> R.string.route_matrix_garnet_ksu_summary
    },
)
