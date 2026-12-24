import { useState, type ReactNode } from "react"
import {
  flexRender,
  getCoreRowModel,
  useReactTable,
  type ColumnDef,
} from "@tanstack/react-table"
import {
  ChevronLeftIcon,
  ChevronRightIcon,
  ChevronsLeftIcon,
  ChevronsRightIcon,
} from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"

/** 한 페이지에 보여 줄 수 있는 행 수: 10~40건, 10건 단위 */
export const PAGE_SIZES = [10, 20, 30, 40] as const
export const DEFAULT_PAGE_SIZE = PAGE_SIZES[0]

/** offset 기반 페이지 정보(서버 또는 화면에서 나눔) */
export type ServerPagination = {
  offset: number
  total: number
  pageSize: number
  onOffsetChange: (offset: number) => void
  /** 주면 페이지당 행 수(10·20·30·40)를 고르는 선택 상자를 보여 줍니다. */
  onPageSizeChange?: (pageSize: number) => void
}

/**
 * 화면에서 받은 목록 전체를 페이지로 나눕니다.
 * 목록이 줄어 현재 페이지가 비면 마지막 페이지로 옮깁니다.
 * resizable 이 false 이면 한 페이지를 기본 10건으로 고정하고 행 수 선택 상자를 숨깁니다.
 */
export function useClientPagination<T>(
  rows: T[],
  { resizable = true }: { resizable?: boolean } = {}
) {
  const [pageSize, setPageSize] = useState<number>(DEFAULT_PAGE_SIZE)
  const [offset, setOffset] = useState(0)
  const total = rows.length
  const lastOffset = total ? Math.floor((total - 1) / pageSize) * pageSize : 0
  const current = Math.min(offset, lastOffset)
  return {
    rows: rows.slice(current, current + pageSize),
    pagination: {
      offset: current,
      total,
      pageSize,
      onOffsetChange: setOffset,
      onPageSizeChange: resizable
        ? (size: number) => {
            setPageSize(size)
            setOffset(0)
          }
        : undefined,
    } satisfies ServerPagination,
  }
}

const pageSizeItems = PAGE_SIZES.map((size) => ({
  value: String(size),
  label: `${size}건씩`,
}))

/** 표 아래의 건수·페이지 이동·페이지당 행 수 선택 */
export function TablePager({
  offset,
  total,
  pageSize,
  shown,
  onOffsetChange,
  onPageSizeChange,
}: ServerPagination & { shown: number }) {
  const pageIndex = Math.floor(offset / pageSize)
  const pageCount = Math.max(Math.ceil(total / pageSize), 1)
  const from = total ? pageIndex * pageSize + 1 : 0
  const to = pageIndex * pageSize + shown
  const canPrevious = pageIndex > 0
  const canNext = pageIndex + 1 < pageCount
  const go = (index: number) => onOffsetChange(index * pageSize)
  return (
    <div className="flex flex-wrap items-center justify-center gap-2 text-sm sm:justify-between">
      <div className="flex items-center gap-2">
        <span className="text-muted-foreground">
          {total}건 중 {from}–{to}
        </span>
        {onPageSizeChange && (
          <Select
            items={pageSizeItems}
            value={String(pageSize)}
            onValueChange={(value) => onPageSizeChange(Number(value))}
          >
            <SelectTrigger
              size="sm"
              aria-label="페이지당 행 수"
              className="bg-card"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {pageSizeItems.map((item) => (
                <SelectItem key={item.value} value={item.value}>
                  {item.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        )}
      </div>
      <div className="flex items-center gap-1.5">
        <span className="mr-2 text-muted-foreground tabular-nums">
          {pageIndex + 1} / {pageCount} 페이지
        </span>
        <Button
          variant="outline"
          size="icon-sm"
          className="max-md:size-9"
          aria-label="처음"
          disabled={!canPrevious}
          onClick={() => go(0)}
        >
          <ChevronsLeftIcon />
        </Button>
        <Button
          variant="outline"
          size="sm"
          className="max-md:h-9"
          disabled={!canPrevious}
          onClick={() => go(pageIndex - 1)}
        >
          <ChevronLeftIcon />
          이전
        </Button>
        <Button
          variant="outline"
          size="sm"
          className="max-md:h-9"
          disabled={!canNext}
          onClick={() => go(pageIndex + 1)}
        >
          다음
          <ChevronRightIcon />
        </Button>
        <Button
          variant="outline"
          size="icon-sm"
          className="max-md:size-9"
          aria-label="마지막"
          disabled={!canNext}
          onClick={() => go(pageCount - 1)}
        >
          <ChevronsRightIcon />
        </Button>
      </div>
    </div>
  )
}

type DataTableProps<TData> = {
  columns: ColumnDef<TData, any>[]
  data: TData[]
  getRowId?: (row: TData, index: number) => string
  pagination?: ServerPagination
  empty?: ReactNode
}

/**
 * shadcn Data Table 패턴(TanStack Table + shadcn Table).
 * 필터·페이지는 서버(또는 useClientPagination)가 처리하므로 받은 행만 그리고,
 * 아래 TablePager 로 페이지를 옮깁니다.
 */
export function DataTable<TData>({
  columns,
  data,
  getRowId,
  pagination,
  empty = "결과가 없습니다.",
}: DataTableProps<TData>) {
  const table = useReactTable({
    data,
    columns,
    getRowId,
    getCoreRowModel: getCoreRowModel(),
  })

  return (
    <div className="grid gap-3">
      <div className="rtable overflow-hidden rounded-xl border bg-card shadow-xs">
        <Table>
          <TableHeader className="bg-muted/50">
            {table.getHeaderGroups().map((group) => (
              <TableRow key={group.id} className="hover:bg-transparent">
                {group.headers.map((header) => (
                  <TableHead
                    key={header.id}
                    className="h-9 px-3 text-xs font-medium text-muted-foreground"
                  >
                    {header.isPlaceholder
                      ? null
                      : flexRender(
                          header.column.columnDef.header,
                          header.getContext()
                        )}
                  </TableHead>
                ))}
              </TableRow>
            ))}
          </TableHeader>
          <TableBody>
            {table.getRowModel().rows.length ? (
              table.getRowModel().rows.map((row) => (
                <TableRow key={row.id}>
                  {row.getVisibleCells().map((cell) => (
                    <TableCell
                      key={cell.id}
                      data-label={
                        typeof cell.column.columnDef.header === "string"
                          ? cell.column.columnDef.header
                          : ""
                      }
                      className={
                        "px-3 py-2.5 align-top " +
                        ((cell.column.columnDef.meta as { className?: string })
                          ?.className ?? "")
                      }
                    >
                      {flexRender(
                        cell.column.columnDef.cell,
                        cell.getContext()
                      )}
                    </TableCell>
                  ))}
                </TableRow>
              ))
            ) : (
              <TableRow className="hover:bg-transparent">
                <TableCell
                  colSpan={columns.length}
                  className="h-24 text-center text-muted-foreground"
                >
                  {empty}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>

      {pagination && <TablePager {...pagination} shown={data.length} />}
    </div>
  )
}
