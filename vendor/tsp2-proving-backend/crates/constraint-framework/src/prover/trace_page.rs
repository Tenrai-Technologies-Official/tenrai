use stwo::core::fields::m31::BaseField;
use stwo::core::poly::circle::MAX_CIRCLE_DOMAIN_LOG_SIZE;
use stwo::core::utils::offset_bit_reversed_circle_domain_index;
use stwo::prover::backend::Backend;
use stwo::prover::{PreprocessedColumnPageError, PreprocessedColumnPageProvider, Trace};

use crate::{FrameworkComponent, FrameworkEval, MAX_N_INTERACTIONS, PREPROCESSED_TRACE_IDX};

// Includes all gathered masks and the two input pages used by a wrapped gather.
pub(super) const MAX_COMPOSITION_PAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_MASKS: usize = 16 * 1024;

struct PagedTree {
    columns: Vec<usize>,
    offsets: Vec<Vec<isize>>,
}

pub(super) struct TracePagePlan {
    trees: Vec<Option<PagedTree>>,
    mask_count: usize,
}

impl TracePagePlan {
    pub(super) fn new<E: FrameworkEval, B: Backend>(
        component: &FrameworkComponent<E>,
        trace: &Trace<'_, B>,
        provider: &dyn PreprocessedColumnPageProvider,
    ) -> Result<Self, PreprocessedColumnPageError> {
        let tree_count = component.trace_locations.len().max(1);
        if tree_count > MAX_N_INTERACTIONS {
            return Err(PreprocessedColumnPageError::Layout("too many composition trees"));
        }
        let mut trees = Vec::with_capacity(tree_count);
        let mut mask_count = 0usize;
        for tree in 0..tree_count {
            let (columns, offsets) = if tree == PREPROCESSED_TRACE_IDX {
                (
                    component.preprocessed_column_indices.clone(),
                    vec![vec![0]; component.preprocessed_column_indices.len()],
                )
            } else {
                let location = &component.trace_locations[tree];
                let offsets = component.mask_offsets().get(tree).cloned().unwrap_or_default();
                if location.tree_index != tree
                    || location.col_end.checked_sub(location.col_start) != Some(offsets.len())
                {
                    return Err(PreprocessedColumnPageError::Layout(
                        "component mask columns do not match their committed locations",
                    ));
                }
                ((location.col_start..location.col_end).collect::<Vec<_>>(), offsets)
            };
            if columns.is_empty() {
                trees.push(None);
                continue;
            }
            let supported = provider.supports_tree_columns(tree, &columns);
            if !supported {
                if provider.requires_tree(tree)
                    || columns.iter().any(|&column| provider.supports_tree_columns(tree, &[column]))
                {
                    return Err(PreprocessedColumnPageError::Layout(
                        "a paged composition tree supplies only part of a component",
                    ));
                }
                if (tree == PREPROCESSED_TRACE_IDX && trace.externally_backed_preprocessed)
                    || columns.iter().any(|&column| {
                        trace.polys.get(tree).and_then(|columns| columns.get(column)).is_none()
                    })
                {
                    return Err(PreprocessedColumnPageError::Layout(
                        "component input has neither a committed resident column nor a page source",
                    ));
                }
                trees.push(None);
                continue;
            }
            for &column in &columns {
                if provider.tree_column_log_size(tree, column)? < component.eval.log_size() {
                    return Err(PreprocessedColumnPageError::Layout(
                        "paged composition column is smaller than the component trace",
                    ));
                }
            }
            mask_count = offsets.iter().try_fold(mask_count, |count, masks| {
                count
                    .checked_add(masks.len())
                    .ok_or(PreprocessedColumnPageError::Layout("composition mask count overflow"))
            })?;
            if mask_count > MAX_MASKS {
                return Err(PreprocessedColumnPageError::Layout(
                    "composition mask metadata exceeds its bounded budget",
                ));
            }
            trees.push(Some(PagedTree { columns, offsets }));
        }
        Ok(Self { trees, mask_count })
    }

    pub(super) fn omitted_trees(&self) -> Vec<bool> {
        self.trees.iter().map(Option::is_some).collect()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.trees.iter().all(Option::is_none)
    }

    pub(super) fn validate_domains(
        &self,
        provider: &dyn PreprocessedColumnPageProvider,
        committed_log_size: u32,
    ) -> Result<(), PreprocessedColumnPageError> {
        if committed_log_size > MAX_CIRCLE_DOMAIN_LOG_SIZE {
            return Err(PreprocessedColumnPageError::Layout(
                "composition domain exceeds the existing circle domain",
            ));
        }
        for (tree, source) in self.trees.iter().enumerate() {
            if let Some(source) = source {
                for &column in &source.columns {
                    if provider.tree_column_log_size(tree, column)? != committed_log_size {
                        return Err(PreprocessedColumnPageError::Layout(
                            "paged composition column domain differs from its committed component \
                             domain",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn page_rows(
        &self,
        provider: &dyn PreprocessedColumnPageProvider,
        minimum_rows: usize,
    ) -> Result<usize, PreprocessedColumnPageError> {
        let values_per_row = self
            .mask_count
            .checked_add(2)
            .ok_or(PreprocessedColumnPageError::Layout("composition page size overflow"))?;
        let max_rows = provider
            .max_page_rows()
            .min(MAX_COMPOSITION_PAGE_BYTES / std::mem::size_of::<BaseField>() / values_per_row);
        if max_rows < minimum_rows || max_rows == 0 {
            return Err(PreprocessedColumnPageError::Layout(
                "composition masks cannot fit one bounded evaluation row",
            ));
        }
        Ok(1usize << (usize::BITS - 1 - max_rows.leading_zeros()))
    }

    pub(super) fn read(
        &self,
        provider: &mut dyn PreprocessedColumnPageProvider,
        rows: std::ops::Range<usize>,
        page_rows: usize,
        trace_log_size: u32,
        eval_log_size: u32,
    ) -> Result<TraceMaskPage, PreprocessedColumnPageError> {
        let domain_rows = 1usize
            .checked_shl(eval_log_size)
            .ok_or(PreprocessedColumnPageError::Layout("composition domain does not fit usize"))?;
        if !page_rows.is_power_of_two()
            || rows.start % page_rows != 0
            || rows.end <= rows.start
            || rows.end > domain_rows
            || rows.len() > page_rows
        {
            return Err(PreprocessedColumnPageError::Layout("invalid composition page range"));
        }
        let mut trees = Vec::with_capacity(self.trees.len());
        for (tree, source) in self.trees.iter().enumerate() {
            let Some(source) = source else {
                trees.push(None);
                continue;
            };
            let mut columns = Vec::with_capacity(source.columns.len());
            for (&column, offsets) in source.columns.iter().zip(&source.offsets) {
                let mut masks = Vec::with_capacity(offsets.len());
                for &offset in offsets {
                    let values = gather_mask(
                        provider,
                        tree,
                        column,
                        rows.clone(),
                        page_rows,
                        trace_log_size,
                        eval_log_size,
                        offset,
                    )?;
                    masks.push((offset, values));
                }
                columns.push(masks);
            }
            trees.push(Some(columns));
        }
        Ok(TraceMaskPage { row_start: rows.start, trees })
    }
}

type ColumnMasks = Vec<(isize, Vec<BaseField>)>;

pub(super) struct TraceMaskPage {
    row_start: usize,
    trees: Vec<Option<Vec<ColumnMasks>>>,
}

impl TraceMaskPage {
    pub(super) fn at(
        &self,
        tree: usize,
        column: usize,
        offset: isize,
        row: usize,
    ) -> Option<BaseField> {
        let columns = self.trees.get(tree)?.as_ref()?;
        let masks = columns.get(column).expect("composition page is missing a bound column");
        let values = &masks
            .iter()
            .find(|(mask_offset, _)| *mask_offset == offset)
            .expect("composition page is missing a bound mask")
            .1;
        Some(values[row.checked_sub(self.row_start).expect("composition row precedes page")])
    }
}

fn read_column(
    provider: &mut dyn PreprocessedColumnPageProvider,
    tree: usize,
    column: usize,
    rows: std::ops::Range<usize>,
) -> Result<Vec<BaseField>, PreprocessedColumnPageError> {
    let row_count = rows.len();
    let mut columns = provider.read_tree_page(tree, &[column], rows)?;
    if columns.len() != 1 || columns[0].len() != row_count {
        return Err(PreprocessedColumnPageError::Layout(
            "composition page shape differs from its request",
        ));
    }
    Ok(columns.pop().unwrap())
}

fn gather_mask(
    provider: &mut dyn PreprocessedColumnPageProvider,
    tree: usize,
    column: usize,
    rows: std::ops::Range<usize>,
    page_rows: usize,
    trace_log_size: u32,
    eval_log_size: u32,
    offset: isize,
) -> Result<Vec<BaseField>, PreprocessedColumnPageError> {
    if offset == 0 {
        return read_column(provider, tree, column, rows);
    }
    if trace_log_size >= eval_log_size || eval_log_size >= isize::BITS - 1 {
        return Err(PreprocessedColumnPageError::Layout("invalid offset composition domain"));
    }
    let offset = offset.rem_euclid(1isize << trace_log_size);
    let domain_rows = 1usize << eval_log_size;
    let mut input_pages: Vec<(usize, Vec<BaseField>)> = Vec::with_capacity(2);
    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        let source_row =
            offset_bit_reversed_circle_domain_index(row, trace_log_size, eval_log_size, offset);
        let page_start = source_row & !(page_rows - 1);
        let page_index = match input_pages.iter().position(|(start, _)| *start == page_start) {
            Some(index) => index,
            None => {
                // A translated aligned bit-reversed page has at most two
                // aligned source pages, including the circle-domain wrap.
                if input_pages.len() == 2 {
                    return Err(PreprocessedColumnPageError::Layout(
                        "composition offset exceeds the two-page gather bound",
                    ));
                }
                let end = (page_start + page_rows).min(domain_rows);
                let values = read_column(provider, tree, column, page_start..end)?;
                input_pages.push((page_start, values));
                input_pages.len() - 1
            }
        };
        result.push(input_pages[page_index].1[source_row - page_start]);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Pages {
        values: Vec<BaseField>,
        page_rows: usize,
        calls: usize,
    }

    impl PreprocessedColumnPageProvider for Pages {
        fn supports_columns(&self, columns: &[usize]) -> bool {
            columns == [0]
        }
        fn max_page_rows(&self) -> usize {
            self.page_rows
        }
        fn column_log_size(&self, _: usize) -> Result<u32, PreprocessedColumnPageError> {
            Ok(self.values.len().ilog2())
        }
        fn read_page(
            &mut self,
            columns: &[usize],
            rows: std::ops::Range<usize>,
        ) -> Result<Vec<Vec<BaseField>>, PreprocessedColumnPageError> {
            assert_eq!(columns, [0]);
            assert!(rows.len() <= self.page_rows);
            self.calls += 1;
            Ok(vec![self.values[rows].to_vec()])
        }
    }

    #[test]
    fn bit_reversed_mask_gathers_match_global_offsets_with_two_bounded_reads() {
        for trace_log in 2..7 {
            for expansion in 1..=2 {
                let eval_log = trace_log + expansion;
                let rows = 1usize << eval_log;
                let values = (0..rows).map(|row| BaseField::from(row as u32)).collect::<Vec<_>>();
                for page_log in 0..=eval_log {
                    let page_rows = 1usize << page_log;
                    let mut pages = Pages { values: values.clone(), page_rows, calls: 0 };
                    for start in (0..rows).step_by(page_rows) {
                        for offset in [-129, -17, -3, -1, 0, 1, 2, 17, 129] {
                            let before = pages.calls;
                            let actual = gather_mask(
                                &mut pages,
                                0,
                                0,
                                start..start + page_rows,
                                page_rows,
                                trace_log,
                                eval_log,
                                offset,
                            )
                            .unwrap();
                            let expected = (start..start + page_rows)
                                .map(|row| {
                                    values[offset_bit_reversed_circle_domain_index(
                                        row, trace_log, eval_log, offset,
                                    )]
                                })
                                .collect::<Vec<_>>();
                            assert_eq!(
                                actual, expected,
                                "trace={trace_log}, eval={eval_log}, page={page_log}, \
                                 start={start}, offset={offset}"
                            );
                            assert!(pages.calls - before <= 2);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn page_budget_accounts_for_all_masks_and_gather_halos() {
        let plan = TracePagePlan { trees: vec![], mask_count: MAX_MASKS };
        let pages = Pages { values: vec![], page_rows: usize::MAX, calls: 0 };
        let rows = plan.page_rows(&pages, 1).unwrap();
        assert!(rows.is_power_of_two());
        assert!(
            (MAX_MASKS + 2) * rows * std::mem::size_of::<BaseField>() <= MAX_COMPOSITION_PAGE_BYTES
        );
        assert!(plan.page_rows(&pages, rows * 2).is_err());
    }
}
